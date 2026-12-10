import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from webhook_bridge import auth, payload, poll, store
from webhook_bridge.policy import Policy, PollSpec, SourceSpec, canonical


def event(key, sequence):
    return {"idempotency_key": key, "entity_type": "item", "entity_id": "one",
            "event_type": "changed", "source_sequence": sequence,
            "occurred_at_unix": 99, "data": {"units": sequence}}


class PollTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "bridge"
        self.spec = SourceSpec("orders", 20, frozenset({"changed"}), frozenset({"item"}),
                               poll=PollSpec(2048, 4, 4, 2000))
        self.policy = Policy("bridge", 2048, {"orders": self.spec}, "0" * 64)
        self.key = os.urandom(32)
        self.ring = {"orders": {"one": auth.KeyEntry("active", self.key)}}
        store.init_db(self.db, self.policy, 100)
        self.pages = {}
        self.requests = []
        self.url = None

    def configure(self, **updates):
        self.spec = replace(self.spec, poll=replace(self.spec.poll, **updates))
        self.policy.sources["orders"] = self.spec

    def page(self, cursor, events, more=False, next_cursor=None, **options):
        raw = canonical({"events": events, "has_more": more, "next_cursor": next_cursor}).encode()
        self.pages[cursor] = {"raw": raw, **options}

    def server(self):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                try:
                    self.reply()
                except (BrokenPipeError, ConnectionResetError):
                    pass  # Deadline tests deliberately close the client socket.

            def reply(self):
                fixture.requests.append(self.path)
                parts = (b"webhook-bridge:v1:poll-req", b"orders", b"one", b"100", self.path.encode())
                frame = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
                expected = hmac.digest(fixture.key, frame, "sha256").hex()
                if not hmac.compare_digest(self.headers.get("X-Bridge-Signature", ""),
                                           "t=100,kid=one,v1=" + expected):
                    self.send_error(401)
                    return
                cursor = parse_qs(urlsplit(self.path).query).get("cursor", [None])[0]
                page = fixture.pages.get(cursor)
                if page is None:
                    self.send_error(404)
                    return
                if page.get("drip_headers"):
                    for byte in b"HTTP/1.1 200 OK\r\nX-Drip: slowly":
                        self.wfile.write(bytes((byte,)))
                        time.sleep(0.04)
                    return
                self.send_response(page.get("status", 200))
                if "location" in page:
                    self.send_header("Location", page["location"])
                raw = page["raw"]
                signature = auth.sign_poll_response(fixture.ring, "orders", "one", 100, cursor, raw)
                for value in page.get("headers", [signature]):
                    self.send_header("X-Source-Signature", value)
                if page.get("chunked"):
                    self.send_header("Transfer-Encoding", "chunked")
                else:
                    self.send_header("Content-Length", str(page.get("length", len(raw))))
                self.end_headers()
                if page.get("drip_body"):
                    for byte in raw:
                        self.wfile.write(bytes((byte,)))
                        time.sleep(0.04)
                elif page.get("chunked"):
                    for part in (raw[:4], raw[4:]):
                        self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                else:
                    self.wfile.write(raw)
                self.close_connection = True

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = False
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.005})
        thread.start()

        def close_server():
            server.shutdown()
            server.server_close()
            thread.join()

        self.addCleanup(close_server)
        self.url = f"http://127.0.0.1:{server.server_port}/events"

    def sync(self):
        if self.url is None:
            self.server()
        return poll.poll_sync(self.db, self.policy, self.ring, "orders", self.url, 100)

    def ledger(self):
        return store.verify_ledger(self.db, self.policy)

    def sql(self, statement):
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(statement).fetchall()

    def deny_page(self, page, reason="INVALID_POLL_PAGE", current=None, seen=()):
        raw = canonical(page).encode()
        with self.assertRaises(payload.PayloadError) as caught:
            poll.parse_page(raw, self.spec, current, set(seen))
        self.assertEqual(caught.exception.reason_code, reason)

    def test_endpoint_host(self):
        for host in ("localhost", "127.0.0.2", "0.0.0.0", "example.invalid", "[::1]"):
            with self.subTest(host=host), self.assertRaises(poll.PollTransportError):
                poll.validate_endpoint(f"http://{host}:80/events")

    def test_endpoint_scheme(self):
        with self.assertRaises(poll.PollTransportError):
            poll.validate_endpoint("https://127.0.0.1:80/events")

    def test_endpoint_port(self):
        for authority in ("127.0.0.1", "127.0.0.1:080", "127.0.0.1:0", "127.0.0.1:65536",
                          "user@127.0.0.1:80", "u:p@127.0.0.1:80"):
            with self.subTest(authority=authority), self.assertRaises(poll.PollTransportError):
                poll.validate_endpoint(f"http://{authority}/events")

    def test_endpoint_path(self):
        for path in ("", "//path", "/a/../b", "/./", "/%2e%2e/a", "/x%2f/y", "/a b", "/a\nb",
                     "/a\rb", "/a\tb", "/a%00", "/q?key=x", "/f#fragment", "/a\\b"):
            with self.subTest(path=path), self.assertRaises(poll.PollTransportError):
                poll.validate_endpoint("http://127.0.0.1:80" + path)
        self.assertEqual(poll.validate_endpoint("http://127.0.0.1:65535/a/b/"),
                         ("http://127.0.0.1:65535", "/a/b/"))

    def test_redirect(self):
        self.page(None, [], status=302, location="/elsewhere")
        with self.assertRaises(poll.PollTransportError):
            self.sync()
        self.assertEqual(self.requests, ["/events"])
        self.assertEqual(self.ledger()["audit_records"], 0)
        self.page(None, [], status=302, location="http://[")
        with self.assertRaises(poll.PollTransportError):
            self.sync()

    def test_http_status(self):
        for status in (204, 304, 408, 503):
            self.page(None, [], status=status)
            with self.subTest(status=status), self.assertRaises(poll.PollTransportError):
                self.sync()
        self.assertEqual(self.ledger()["audit_records"], 0)

    def test_proxy_disabled(self):
        self.page(None, [])
        with patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1"}, clear=True):
            with patch("urllib.request.proxy_bypass", return_value=False):
                try:
                    self.assertEqual(self.sync()["status"], "ok")
                except poll.PollTransportError as exc:
                    self.fail(f"loopback request with ambient HTTP_PROXY failed: {exc}")

    def test_signed_request_cursor_encoding(self):
        self.page(None, [event("first", 2)], True, "p:2")
        self.page("p:2", [event("late", 1)], False, "last")
        result = self.sync()
        self.assertEqual(self.requests, ["/events", "/events?cursor=p%3A2"])
        self.assertEqual(result, {"status": "ok", "source_id": "orders", "reason_code": "OK",
                                 "admitted_pending": 1, "admitted_superseded": 1,
                                 "duplicates_ignored": 0, "pages_committed": 2,
                                 "cursor_before": None, "cursor_after": "last",
                                 "head_chain_sha256": self.ledger()["head_chain_sha256"],
                                 "truncated_by_page_limit": False})
        self.assertEqual(self.sql("SELECT pages_committed, events_examined, updated_at_unix, last_audit_seq "
                                  "FROM source_cursors"), [(2, 2, 100, 2)])

    def test_truncation_and_resume(self):
        self.configure(max_pages_per_run=1)
        self.page(None, [event("first", 1)], True, "c1")
        self.page("c1", [event("second", 2)], False, "c2")
        first = self.sync()
        self.assertTrue(first["truncated_by_page_limit"])
        self.assertEqual(first["pages_committed"], 1)
        second = self.sync()
        self.assertEqual((second["cursor_before"], second["cursor_after"]), ("c1", "c2"))
        self.assertFalse(second["truncated_by_page_limit"])

    def test_empty_tail(self):
        self.page(None, [])
        self.assertEqual(self.sync()["pages_committed"], 0)
        self.assertEqual(self.ledger()["source_cursors"], {})
        self.page(None, [event("first", 1)], True, "c")
        self.page("c", [], False, "c")
        self.assertEqual(self.sync()["pages_committed"], 1)
        before = self.ledger()
        tail = self.sync()
        self.assertEqual((tail["cursor_before"], tail["cursor_after"], tail["pages_committed"]), ("c", "c", 0))
        self.assertEqual(self.ledger(), before)

    def test_transport_failure_after_checkpoint(self):
        self.page(None, [event("a", 1)], True, "one")
        self.page("one", [event("b", 2)], False, "two", status=503)
        with self.assertRaises(poll.PollTransportError):
            self.sync()
        before = self.ledger()
        self.assertEqual(before["source_cursors"], {"orders": "one"})
        self.assertEqual((before["inbox_events"], before["audit_records"]), (1, 1))
        self.page("one", [event("b", 2)], False, "two")
        retry = self.sync()
        self.assertEqual((retry["pages_committed"], retry["cursor_before"], retry["cursor_after"]),
                         (1, "one", "two"))

    def test_webhook_then_poll_duplicate(self):
        obj = event("a", 2)
        raw = json.dumps(obj, indent=2).encode()
        header = auth.sign_webhook(self.ring, "orders", "one", 100, raw)
        store.ingest_webhook(self.db, self.policy, self.ring, "orders", header, raw, 100)
        self.page(None, [obj, event("b", 1)], False, "end")
        receipt = self.sync()
        self.assertEqual((receipt["duplicates_ignored"], receipt["admitted_superseded"]), (1, 1))
        self.assertEqual(self.sql("SELECT ingress_kind, duplicate_count FROM inbox_events ORDER BY event_seq"),
                         [("webhook", 1), ("poll", 0)])

    def recovery(self, bad_events, reason, **options):
        self.page(None, [event("a", 1)], True, "one")
        self.page("one", bad_events, False, "two", **options)
        receipt = self.sync()
        self.assertEqual((receipt["status"], receipt["reason_code"], receipt["pages_committed"]),
                         ("denied", reason, 1))
        self.assertEqual(receipt["cursor_after"], "one")
        self.assertEqual((receipt["admitted_pending"], receipt["duplicates_ignored"]), (1, 0))
        self.assertFalse(receipt["truncated_by_page_limit"])
        ledger = self.ledger()
        self.assertEqual((ledger["inbox_events"], ledger["audit_records"], ledger["duplicate_replays"]),
                         (1, 2, 0))
        self.assertEqual(ledger["source_cursors"], {"orders": "one"})
        self.assertEqual(self.sql("SELECT max_source_sequence FROM entity_watermarks"), [(1,)])
        last = self.sql("SELECT idempotency_key,raw_body_sha256,payload_sha256 FROM admission_audit "
                        "ORDER BY audit_seq DESC LIMIT 1")[0]
        self.assertEqual(last[1], hashlib.sha256(self.pages["one"]["raw"]).hexdigest())
        self.page("one", [event("fixed", 2)], False, "two")
        fixed = self.sync()
        self.assertEqual((fixed["status"], fixed["cursor_before"], fixed["pages_committed"]), ("ok", "one", 1))
        self.assertEqual(self.requests, ["/events", "/events?cursor=one", "/events?cursor=one"])
        self.assertEqual(self.ledger()["source_cursors"], {"orders": "two"})
        return last

    def test_page_conflict_atomic(self):
        conflicting = event("a", 4)
        row = self.recovery([event("new", 3), conflicting], "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
        self.assertEqual(row[0], "a")
        self.assertEqual(row[2], payload.validate_envelope_obj(conflicting, self.spec).payload_sha256)

    def test_midrun_schema_recovery(self):
        row = self.recovery([], "INVALID_POLL_PAGE")
        self.assertEqual((row[0], row[2]), ("", ""))

    def test_midrun_auth_recovery(self):
        row = self.recovery([event("new", 3)], "MALFORMED_SIGNATURE_HEADER", headers=[])
        self.assertEqual((row[0], row[2]), ("", ""))

    def test_hmac_before_json(self):
        self.pages[None] = {"raw": b"not a JSON page", "headers": ["bogus"]}
        with patch.object(poll, "parse_page", side_effect=AssertionError("parsed unauthenticated page")) as parser:
            result = self.sync()
            parser.assert_not_called()
        self.assertEqual((result["status"], result["reason_code"]), ("denied", "MALFORMED_SIGNATURE_HEADER"))
        self.assertEqual(self.ledger()["decisions"]["auth_denied"], 1)

    def test_ambiguous_signature(self):
        self.page(None, [])
        raw = self.pages[None]["raw"]
        sig = auth.sign_poll_response(self.ring, "orders", "one", 100, None, raw)
        self.pages[None]["headers"] = [sig, sig]
        self.assertEqual(self.sync()["reason_code"], "MALFORMED_SIGNATURE_HEADER")

    def test_cursor_bound_mac(self):
        self.page(None, [event("a", 1)], True, "one")
        self.page("one", [event("b", 2)], False, "two")
        second = self.pages["one"]
        second["headers"] = [auth.sign_poll_response(self.ring, "orders", "one", 100, None, second["raw"])]
        result = self.sync()
        self.assertEqual((result["reason_code"], result["cursor_after"]), ("SIGNATURE_INVALID", "one"))

    def test_oversized_body(self):
        self.page(None, [])
        size = len(self.pages[None]["raw"])
        self.configure(max_page_bytes=size)
        self.assertEqual(self.sync()["status"], "ok")
        self.configure(max_page_bytes=size - 1)
        with self.assertRaises(poll.PollTransportError):
            self.sync()
        self.assertEqual(self.ledger()["audit_records"], 0)

    def test_chunked_bytes(self):
        self.page(None, [event("a", 1)], False, "last", chunked=True)
        self.assertEqual(self.sync()["admitted_pending"], 1)

    def test_incomplete_body(self):
        self.page(None, [], length=500)
        with self.assertRaises(poll.PollTransportError):
            self.sync()
        self.assertEqual(self.ledger()["audit_records"], 0)

    def check_deadline(self, **options):
        self.configure(timeout_ms=100)
        self.page(None, [], **options)
        start = time.monotonic()
        with self.assertRaises(poll.PollTransportError):
            self.sync()
        self.assertLess(time.monotonic() - start, 0.9)
        self.assertEqual(self.ledger()["audit_records"], 0)

    def test_header_deadline(self):
        self.check_deadline(drip_headers=True)

    def test_body_deadline(self):
        self.check_deadline(drip_body=True)

    def test_cycle(self):
        self.page(None, [event("a", 1)], True, "c1")
        self.page("c1", [event("b", 2)], True, "c2")
        self.page("c2", [event("c", 3)], False, "c1")
        report = self.sync()
        self.assertEqual((report["reason_code"], report["cursor_after"], report["pages_committed"]),
                         ("INVALID_POLL_PAGE", "c2", 2))
        self.assertEqual(self.ledger()["inbox_events"], 2)

    def test_stagnation(self):
        self.deny_page({"events": [event("a", 1)], "has_more": True, "next_cursor": "same"}, current="same")

    def test_framing(self):
        base = {"events": [event("a", 1)], "has_more": False, "next_cursor": "done"}
        for page in (dict(base, events=None), dict(base, unexpected=None), dict(base, has_more=1),
                     dict(base, next_cursor=None), dict(base, next_cursor="bad cursor"),
                     dict(base, next_cursor="x" * 257), dict(base, events=[]),
                     dict(base, events=[], has_more=True, next_cursor=None)):
            with self.subTest(fields=page.keys()):
                self.deny_page(page)

    def test_max_events(self):
        page = {"events": [event(f"e{i}", i+1) for i in range(5)], "has_more": False, "next_cursor": "c"}
        self.deny_page(page)
        page["events"].pop()
        envelopes, _, _ = poll.parse_page(canonical(page).encode(), self.spec, None, set())
        self.assertEqual(len(envelopes), 4)

    def test_page_encoding_and_json(self):
        for raw in (b"\x00", b"\xff", b"\xef\xbb\xbf{}", b"{", b"[" * 17 + b"]" * 17,
                    b'{"events":[],"events":[],"has_more":false,"next_cursor":null}',
                    b'{"events":[1.5],"has_more":true,"next_cursor":"c"}'):
            with self.subTest(raw=raw), self.assertRaises(payload.PayloadError) as caught:
                poll.parse_page(raw, self.spec, None, set())
            self.assertEqual(caught.exception.reason_code, "INVALID_UTF8_OR_FRAMING" if raw[:1] in
                             (b"\x00", b"\xff", b"\xef") else "INVALID_JSON_SYNTAX_OR_DEPTH")

    def test_envelope_reason(self):
        row = self.recovery([event("new", 2), dict(event("invalid", 3), event_type="other")],
                            "UNSUPPORTED_EVENT_OR_ENTITY_TYPE")
        self.assertEqual((row[0], row[2]), ("", ""))

    def test_page_duplicate(self):
        self.recovery([event("new", 2), event("new", 3)], "DUPLICATE_PAGE_EVENT_KEY")

    def test_concurrent_cursor(self):
        self.page(None, [event("first", 1)], False, "c")
        raw = self.pages[None]["raw"]
        sig = auth.sign_poll_response(self.ring, "orders", "one", 100, None, raw)
        self.sync()
        before = self.ledger()
        with self.assertRaisesRegex(store.StoreError, "concurrent cursor modification"):
            store.apply_poll_page(self.db, self.policy, self.ring, "orders", None, set(), raw, sig, 100)
        self.assertEqual(self.ledger(), before)
