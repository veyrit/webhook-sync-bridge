"""End-to-end loopback delivery, target responses and fencing at the HTTP boundary."""

import http.client
import json
import os
import socket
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

from webhook_bridge import auth, delivery, store
from webhook_bridge.policy import DeliverySpec, Policy, SourceSpec, canonical


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "bridge"
        spec = SourceSpec("orders", 30, frozenset({"updated"}), frozenset({"item"}))
        self.policy = Policy("bridge", 2048, {"orders": spec}, "0" * 64, DeliverySpec())
        self.ring = {"orders": {"current": auth.KeyEntry("active", os.urandom(32))}}
        store.init_db(self.db, self.policy, 100)
        self.requests = []
        self.status = 200
        self.body = b""
        self.declared_size = None
        self.drip = False
        self.on_post = None
        self.url = None

    def add(self, key, sequence=1, entity=None):
        event = {"event_type": "updated", "entity_type": "item", "idempotency_key": key,
                 "entity_id": entity or key, "source_sequence": sequence, "occurred_at_unix": 99,
                 "data": {"units": sequence, "name": "café"}}
        raw = canonical(event).encode("ascii")
        sig = auth.sign_webhook(self.ring, "orders", "current", 100, raw)
        return store.ingest_webhook(self.db, self.policy, self.ring, "orders", sig, raw, 100)

    def start_target(self):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                fixture.requests.append((raw, self.headers, self.path, self.request_version))
                if fixture.on_post:
                    fixture.on_post(self.headers)
                self.send_response(fixture.status)
                if fixture.status in (301, 302, 303, 307, 308):
                    self.send_header("Location", "/unexpected")
                length = len(fixture.body) if fixture.declared_size is None else fixture.declared_size
                self.send_header("Content-Length", str(length))
                self.end_headers()
                try:
                    if fixture.drip:
                        for octet in fixture.body:
                            self.wfile.write(bytes((octet,)))
                            time.sleep(0.035)
                    else:
                        self.wfile.write(fixture.body)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                self.close_connection = True

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = False
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.005})
        thread.start()

        def finish():
            server.shutdown()
            server.server_close()
            thread.join()

        self.addCleanup(finish)
        self.url = f"http://127.0.0.1:{server.server_port}/target"

    def batch(self, now=100, limit=None):
        if self.url is None:
            self.start_target()
        return delivery.deliver_batch(self.db, self.policy, self.url, "worker", now, limit)

    def rows(self, columns, table="inbox_events"):
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(f"SELECT {columns} FROM {table} ORDER BY rowid").fetchall()

    def test_status_classification(self):
        for status in (200, 201, 202, 204):
            self.assertEqual(store.target_result(status)[0], "delivered")
        expected = {
            301: ("permanent", "TARGET_REDIRECT_FORBIDDEN"),
            302: ("permanent", "TARGET_REDIRECT_FORBIDDEN"),
            303: ("permanent", "TARGET_REDIRECT_FORBIDDEN"),
            307: ("permanent", "TARGET_REDIRECT_FORBIDDEN"),
            308: ("permanent", "TARGET_REDIRECT_FORBIDDEN"),
            408: ("retryable", "TARGET_HTTP_408"), 425: ("retryable", "TARGET_HTTP_425"),
            429: ("retryable", "TARGET_HTTP_429"), 499: ("permanent", "TARGET_HTTP_4XX"),
            500: ("retryable", "TARGET_HTTP_5XX"), 599: ("retryable", "TARGET_HTTP_5XX"),
            206: ("retryable", "TARGET_TRANSPORT_ERROR"), 304: ("retryable", "TARGET_TRANSPORT_ERROR"),
        }
        for status, result in expected.items():
            with self.subTest(status=status):
                self.assertEqual(store.target_result(status), result)

    def test_wire_contract(self):
        self.add("one")
        self.assertEqual(self.batch()["delivered"], 1)
        digest, lease = self.rows("payload_sha256, (SELECT lease_token FROM delivery_audit LIMIT 1)")[0]
        expected = {"bridge_id": "bridge", "idempotency_key": "one", "data": {"name": "café", "units": 1},
                    "entity_id": "one", "entity_type": "item", "event_seq": 1, "event_type": "updated",
                    "ingress_kind": "webhook", "occurred_at_unix": 99, "ordering_namespace": "orders",
                    "payload_sha256": digest, "source_id": "orders", "source_sequence": 1}
        raw, headers, path, version = self.requests[0]
        self.assertEqual(raw, canonical(expected).encode("ascii"))
        self.assertEqual((path, version), ("/target", "HTTP/1.1"))
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(headers["Idempotency-Key"], f"bridge:1:{digest}")
        self.assertEqual(headers["X-Bridge-Attempt"], "1")
        self.assertEqual(headers["X-Bridge-Lease-Token"], lease)

    def test_all_success_statuses(self):
        for status in (200, 201, 202, 204):
            self.add(str(status))
            self.status = status
            receipt = self.batch()
            self.assertEqual((receipt["attempted"], receipt["delivered"]), (1, 1))
        self.assertEqual(self.rows("last_http_status"), [(200,), (201,), (202,), (204,)])

    def test_empty_batch(self):
        self.assertEqual(self.batch(), {"attempted": 0, "delivered": 0, "dead_lettered": 0,
                                       "retry_scheduled": 0, "stale_leases_lost": 0, "worker_id": "worker",
                                       "delivery_head_chain_sha256": store.GENESIS})
        self.assertEqual(self.requests, [])

    def test_superseded_omitted(self):
        self.add("new", 2, "shared")
        self.add("late", 1, "shared")
        self.assertEqual(self.batch()["attempted"], 1)
        self.assertEqual([json.loads(r[0])["idempotency_key"] for r in self.requests], ["new"])
        self.assertEqual(self.rows("delivery_state,attempt_count"), [("delivered", 1), ("superseded", 0)])

    def test_retry_until_exhaustion(self):
        self.add("unavailable")
        now = 100
        for i, status in enumerate((408, 425, 429, 500, 503), 1):
            self.status = status
            receipt = self.batch(now)
            code = f"TARGET_HTTP_{status}" if status < 500 else "TARGET_HTTP_5XX"
            self.assertEqual(self.rows("last_error_code,last_http_status"), [(code, status)])
            if i < 5:
                self.assertEqual(receipt["retry_scheduled"], 1)
                now += 2 ** i
                self.assertEqual(self.rows("next_attempt_at_unix"), [(now,)])
                self.assertEqual(self.batch(now - 1)["attempted"], 0)
            else:
                self.assertEqual(receipt["dead_lettered"], 1)
        self.assertEqual(self.rows("terminal_reason_code,attempt_count", "dead_letter_queue"),
                         [("MAX_ATTEMPTS_EXHAUSTED", 5)])

    def test_permanent_without_retry(self):
        self.body = os.urandom(24).hex().encode()
        for status in (400, 404, 422, 302):
            self.status = status
            self.add(str(status))
            self.assertEqual(self.batch()["dead_lettered"], 1)
        errors = self.rows("last_error_code,terminal_reason_code,attempt_count", "dead_letter_queue")
        self.assertEqual(errors, [("TARGET_HTTP_4XX", "PERMANENT_TARGET_REJECTION", 1)] * 3 +
                         [("TARGET_REDIRECT_FORBIDDEN", "PERMANENT_TARGET_REJECTION", 1)])
        self.assertEqual([r[2] for r in self.requests], ["/target"] * 4)
        for table in ("admission_audit", "delivery_audit", "dead_letter_queue"):
            self.assertNotIn(self.body.decode(), repr(self.rows("*", table)))

    def test_unexpected_status(self):
        self.status = 206
        self.add("partial")
        self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertEqual(self.rows("last_http_status,last_error_code"), [(0, "TARGET_TRANSPORT_ERROR")])

    def test_truncated_response(self):
        self.add("short")
        self.declared_size = 40
        self.body = b"x"
        self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertEqual(self.rows("last_http_status,last_error_code"), [(0, "TARGET_TRANSPORT_ERROR")])

    def test_response_limit(self):
        self.add("fits")
        self.body = bytes(65_536)
        self.assertEqual(self.batch()["delivered"], 1)
        self.add("oversize")
        self.body += b"x"
        self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertEqual(self.rows("last_error_code"), [("",), ("TARGET_TRANSPORT_ERROR",)])

    def test_error_response_is_bounded(self):
        self.add("large")
        self.status = 422
        self.body = bytes(65_537)
        self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertEqual(self.rows("last_http_status,last_error_code"), [(0, "TARGET_TRANSPORT_ERROR")])

    def test_connection_refused(self):
        self.add("down")
        with socket.socket() as reserved_port:
            reserved_port.bind(("127.0.0.1", 0))
            self.url = f"http://127.0.0.1:{reserved_port.getsockname()[1]}/closed"
            self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertEqual(self.rows("last_http_status,last_error_code"), [(0, "TARGET_TRANSPORT_ERROR")])

    def test_absolute_deadline(self):
        self.add("slow")
        self.policy = replace(self.policy, delivery=replace(self.policy.delivery, target_timeout_ms=100))
        self.body = bytes(100)
        self.drip = True
        start = time.monotonic()
        self.assertEqual(self.batch()["retry_scheduled"], 1)
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertEqual(self.rows("last_http_status,last_error_code"), [(0, "TARGET_TIMEOUT")])

    def test_proxy_disabled(self):
        self.add("direct")
        with patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1"}, clear=True):
            with patch("urllib.request.proxy_bypass", return_value=False):
                self.assertEqual(self.batch()["delivered"], 1)

    def test_arguments_before_claim(self):
        self.add("waiting")
        base = ("http://127.0.0.1:1/sink", "worker", 100, 1)
        for i, value in ((0, "http://localhost:1/sink"), (0, "http://127.0.0.1:1/sink?q=x"),
                         (1, "Bad"), (2, True), (2, -1), (3, 0), (3, True), (3, 51)):
            args = list(base)
            args[i] = value
            with self.subTest(i=i, value=value), patch.object(store, "claim_next_delivery",
                     side_effect=AssertionError("claim attempted")), self.assertRaises(ValueError):
                delivery.deliver_batch(self.db, self.policy, *args)
        self.assertEqual(self.rows("attempt_count"), [(0,)])

    def test_batch_limit(self):
        for key in ("one", "two", "three"):
            self.add(key)
        self.policy = replace(self.policy, delivery=replace(self.policy.delivery, batch_limit=2))
        self.assertEqual(self.batch()["attempted"], 2)
        self.assertEqual(self.batch(limit=1)["attempted"], 1)

    def test_stale_worker_stops_batch(self):
        self.add("first")
        self.add("other")
        recoveries = []
        self.on_post = lambda headers: recoveries.append(
            store.recover_expired_leases(self.db, self.policy, "janitor", 130))
        result = self.batch()
        self.assertEqual(recoveries[0]["recovered_to_retry"], 1)
        self.assertEqual((result["attempted"], result["stale_leases_lost"]), (1, 1))
        self.assertEqual(self.rows("delivery_state"), [("retry_scheduled",), ("pending",)])
        self.assertEqual(result["delivery_head_chain_sha256"], recoveries[0]["delivery_head_chain_sha256"])

    def test_crash_after_target_effect(self):
        self.add("once")
        effects = []
        processed = set()

        def apply_once(headers):
            key = headers["Idempotency-Key"]
            if key not in processed:
                effects.append(json.loads(self.requests[-1][0])["idempotency_key"])
                processed.add(key)

        self.on_post = apply_once
        with patch.object(store, "settle_delivery", side_effect=RuntimeError("worker stopped")):
            with self.assertRaises(RuntimeError):
                self.batch()
        self.assertEqual(effects, ["once"])
        self.assertEqual(self.rows("delivery_state"), [("in_flight",)])
        store.recover_expired_leases(self.db, self.policy, "janitor", 130)
        self.assertEqual(self.batch(132)["delivered"], 1)
        self.assertEqual(effects, ["once"])
        first, second = (r[1] for r in self.requests)
        self.assertEqual(first["Idempotency-Key"], second["Idempotency-Key"])
        self.assertEqual((first["X-Bridge-Attempt"], second["X-Bridge-Attempt"]), ("1", "2"))
        self.assertNotEqual(first["X-Bridge-Lease-Token"], second["X-Bridge-Lease-Token"])
