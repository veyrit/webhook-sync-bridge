import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from webhook_bridge import auth
from webhook_bridge.policy import Policy, SourceSpec


def new_entry(key_id, status="active"):
    return {"key_id": key_id, "status": status, "secret_hex": os.urandom(32).hex()}


def oracle(secret, source, kid, timestamp, body):
    parts = (b"webhook-bridge:v1:sig", source.encode(), kid.encode(), str(timestamp).encode(), body)
    mac = hmac.new(secret, digestmod=hashlib.sha256)
    for part in parts:
        mac.update(len(part).to_bytes(4, "big"))
        mac.update(part)
    return f"t={timestamp},kid={kid},v1={mac.hexdigest()}"


class AuthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name, "ring.json")
        self.doc = {"format_version": 1, "sources": {"shop": [new_entry("k")]}}
        self.path.touch(mode=0o600)
        self.ring = self.load()
        spec = SourceSpec("shop", 30, frozenset({"new"}), frozenset({"item"}))
        self.policy = Policy("b", 1024, {"shop": spec}, "0" * 64)
        self.body = b"this is deliberately not JSON"
        self.header = auth.sign_webhook(self.ring, "shop", "k", 100, self.body)

    def load(self):
        self.path.write_text(json.dumps(self.doc))
        return auth.load_secrets(self.path)

    def verify(self, header=None, *, now=100, source="shop", body=None):
        return auth.verify_webhook_signature(
            self.policy, self.ring, source, self.header if header is None else header,
            self.body if body is None else body, now,
        )

    def reject_ring(self):
        with self.assertRaises(auth.AuthConfigError):
            self.load()

    def poll_oracle(self, domain, *parts):
        key = self.ring["shop"]["k"].secret_bytes
        fields = (b"webhook-bridge:v1:" + domain, b"shop", b"k", b"100", *parts)
        framed = b"".join(len(field).to_bytes(4, "big") + field for field in fields)
        return "t=100,kid=k,v1=" + hmac.digest(key, framed, "sha256").hex()

    def poll_response(self, cursor=None):
        return auth.sign_poll_response(self.ring, "shop", "k", 100, cursor, self.body)

    def verify_response(self, header, cursor=None, now=100, raw=None):
        return auth.verify_poll_response(self.policy, self.ring, "shop", header, cursor,
                                         self.body if raw is None else raw, now)

    def test_poll_request_frame(self):
        path = "/page?cursor=a%3Ab"
        kid, header = auth.sign_poll_request(self.ring, "shop", 100, path)
        self.assertEqual(kid, "k")
        self.assertEqual(header, self.poll_oracle(b"poll-req", path.encode("ascii")))
        self.assertNotEqual(header, auth.sign_poll_request(self.ring, "shop", 100, "/page")[1])

    def test_poll_request_key_choice(self):
        self.doc["sources"]["shop"].extend([new_entry("a", "retiring"), new_entry("b")])
        self.ring = self.load()
        kid, _ = auth.sign_poll_request(self.ring, "shop", 100, "/events")
        self.assertEqual(kid, "b")

    def test_poll_request_needs_active(self):
        for ring in ({}, {"shop": {"k": auth.KeyEntry("retiring", os.urandom(32))}}):
            with self.assertRaises(auth.AuthConfigError):
                auth.sign_poll_request(ring, "shop", 100, "/events")

    def test_poll_response_frame(self):
        for cursor in (None, "a:b", "A" * 256):
            self.assertEqual(self.poll_response(cursor),
                             self.poll_oracle(b"poll-resp", (cursor or "").encode(), self.body))

    def test_poll_response_cursor_bound(self):
        header = self.poll_response("start")
        self.assertIsNone(self.verify_response(header, "start").reason_code)
        for cursor in (None, "next", "START"):
            self.assertEqual(self.verify_response(header, cursor).reason_code, "SIGNATURE_INVALID")

    def test_poll_response_raw_bytes_bound(self):
        self.assertEqual(self.verify_response(self.poll_response(), raw=self.body + b" ").reason_code,
                         "SIGNATURE_INVALID")

    def test_poll_protocol_domains(self):
        header = self.poll_response()
        self.assertEqual(self.verify(header=header).reason_code, "SIGNATURE_INVALID")
        self.assertEqual(self.verify_response(self.header).reason_code, "SIGNATURE_INVALID")
        _, request = auth.sign_poll_request(self.ring, "shop", 100, "/events")
        self.assertEqual(self.verify_response(request, raw=b"/events").reason_code, "SIGNATURE_INVALID")

    def test_retiring_poll_key(self):
        header = self.poll_response()
        self.doc["sources"]["shop"][0]["status"] = "retiring"
        self.doc["sources"]["shop"].append(new_entry("next"))
        self.ring = self.load()
        self.assertIsNone(self.verify_response(header).reason_code)
        with self.assertRaises(auth.AuthConfigError):
            self.poll_response()

    def test_poll_skew_and_mac_order(self):
        header = self.poll_response("A")
        for now in (70, 130):
            self.assertIsNone(self.verify_response(header, "A", now).reason_code)
        for now in (69, 131):
            self.assertEqual(self.verify_response(header, "A", now).reason_code,
                             "TIMESTAMP_OUT_OF_SKEW")
            self.assertEqual(self.verify_response(header, "B", now).reason_code,
                             "SIGNATURE_INVALID")

    def test_poll_unknown_key_comparison(self):
        header = self.poll_response().replace("kid=k", "kid=unknown")
        with patch.object(hmac, "digest", wraps=hmac.digest) as digest:
            with patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as compare:
                result = self.verify_response(header)
        self.assertEqual(result.reason_code, "UNKNOWN_KEY_ID")
        self.assertEqual(digest.call_args.args[0], bytes([90]) * 32)
        compare.assert_called_once()

    def test_poll_header_grammar(self):
        header = self.poll_response()
        for malformed in (header + " ", header[:-1], header.replace("t=100", "t=0100"),
                          header.upper(), header * 4, header.replace("t=100,", f"t={2**63},", 1)):
            self.assertEqual(self.verify_response(malformed).reason_code, "MALFORMED_SIGNATURE_HEADER")

    def test_private_modes(self):
        for mode in (0o400, 0o600):
            self.path.chmod(mode)
            self.assertEqual(auth.load_secrets(self.path), self.ring)

    def test_wrong_owner(self):
        with patch.object(os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(auth.AuthConfigError):
                auth.load_secrets(self.path)

    def test_symlink(self):
        link = self.path.with_suffix(".link")
        link.symlink_to(self.path)
        with self.assertRaises(auth.AuthConfigError):
            auth.load_secrets(link)

    def test_hardlink(self):
        self.path.with_suffix(".other").hardlink_to(self.path)
        with self.assertRaises(auth.AuthConfigError):
            auth.load_secrets(self.path)

    def test_secret_file_bound(self):
        self.path.write_bytes(self.path.read_bytes().ljust(65536))
        self.assertEqual(auth.load_secrets(self.path), self.ring)
        with self.path.open("ab") as stream:
            stream.write(b" ")
        with self.assertRaises(auth.AuthConfigError):
            auth.load_secrets(self.path)

    def test_strict_ring_json(self):
        for raw in (b'{"a":1,"a":2}', b"[]", b'{"sources":NaN}', b"[" * 9 + b"]" * 9,
                    b"\xef\xbb\xbf" + self.path.read_bytes()):
            self.path.write_bytes(raw)
            with self.assertRaises(auth.AuthConfigError):
                auth.load_secrets(self.path)

    def test_ring_version_bool(self):
        self.doc["format_version"] = True
        self.reject_ring()

    def test_unknown_ring_field(self):
        self.doc["unexpected"] = None
        self.reject_ring()

    def test_unknown_entry_field(self):
        self.doc["sources"]["shop"][0]["unexpected"] = None
        self.reject_ring()

    def test_no_sources(self):
        self.doc["sources"] = {}
        self.reject_ring()

    def test_too_many_sources(self):
        self.doc["sources"] = {f"s{i}": [new_entry("k")] for i in range(32)}
        self.assertEqual(len(self.load()), 32)
        self.doc["sources"]["extra"] = [new_entry("k")]
        self.reject_ring()

    def test_too_many_keys(self):
        self.doc["sources"]["shop"] = [new_entry(f"k{i}") for i in range(8)]
        self.assertEqual(len(self.load()["shop"]), 8)
        self.doc["sources"]["shop"].append(new_entry("ninth"))
        self.reject_ring()

    def test_empty_source_key_list(self):
        self.doc["sources"]["shop"] = []
        self.reject_ring()

    def test_repeat_key_id(self):
        self.doc["sources"]["shop"].append(new_entry("k"))
        self.reject_ring()

    def test_secret_reuse_same_source(self):
        entry = dict(self.doc["sources"]["shop"][0], key_id="alternate")
        self.doc["sources"]["shop"].append(entry)
        self.reject_ring()

    def test_secret_reuse_other_source(self):
        self.doc["sources"]["other"] = self.doc["sources"]["shop"]
        self.reject_ring()

    def test_bad_source_slug(self):
        self.doc["sources"]["A"] = self.doc["sources"].pop("shop")
        self.reject_ring()

    def test_bad_key_slug(self):
        self.doc["sources"]["shop"][0]["key_id"] = "a:b"
        self.reject_ring()

    def test_low_variety(self):
        distinct = bytes(sorted(set(os.urandom(64)))[:8])
        self.doc["sources"]["shop"][0]["secret_hex"] = (distinct * 4).hex()
        self.assertEqual(self.load()["shop"]["k"].secret_bytes, distinct * 4)
        self.doc["sources"]["shop"][0]["secret_hex"] = (distinct[:7] * 5).hex()
        self.reject_ring()

    def test_invalid_key_encodings(self):
        secret = os.urandom(64).hex()
        self.doc["sources"]["shop"][0]["secret_hex"] = secret
        self.assertEqual(len(self.load()["shop"]["k"].secret_bytes), 64)
        for value in (secret[:62], secret + "00", secret[:65], "A" + secret[1:], "x" + secret[1:]):
            self.doc["sources"]["shop"][0]["secret_hex"] = value
            self.reject_ring()

    def test_all_retiring(self):
        self.doc["sources"]["shop"][0]["status"] = "retiring"
        self.reject_ring()

    def test_unknown_status(self):
        self.doc["sources"]["shop"][0]["status"] = "retired"
        self.reject_ring()

    def test_missing_coverage(self):
        with self.assertRaises(auth.AuthConfigError):
            auth.require_coverage(self.policy, {})
        with self.assertRaises(auth.AuthConfigError):
            auth.verify_webhook_signature(self.policy, {}, "shop", "", b"", 100)

    def test_active_signing_oracle(self):
        self.assertEqual(self.header, oracle(self.ring["shop"]["k"].secret_bytes, "shop",
                                             "k", 100, self.body))

    def test_retiring_verification(self):
        self.doc["sources"]["shop"][0]["status"] = "retiring"
        self.doc["sources"]["shop"].append(new_entry("next"))
        self.ring = self.load()
        self.assertIsNone(self.verify().reason_code)
        with self.assertRaises(auth.AuthConfigError):
            auth.sign_webhook(self.ring, "shop", "k", 100, self.body)

    def test_skew_edges(self):
        for now in (70, 100, 130):
            self.assertIsNone(self.verify(now=now).reason_code)
        for now in (69, 131):
            self.assertEqual(self.verify(now=now).reason_code, "TIMESTAMP_OUT_OF_SKEW")

    def test_timestamp_limits(self):
        for t in (0, 2**63 - 1):
            header = auth.sign_webhook(self.ring, "shop", "k", t, self.body)
            receipt = self.verify(header, now=t)
            self.assertIsNone(receipt.reason_code)
            self.assertEqual(receipt.timestamp, t)
        for t in (-1, True, 2**63):
            with self.assertRaises(auth.AuthConfigError):
                auth.sign_webhook(self.ring, "shop", "k", t, self.body)

        with self.subTest(mac_contains="100"):
            mac = "100" + "a" * 61
            header = f"t={2**63},kid=k,v1={mac}"
            self.assertIsNotNone(auth.HEADER.fullmatch(header))
            self.assertEqual(self.verify(header).reason_code, "MALFORMED_SIGNATURE_HEADER")

    def test_invalid_mac_before_skew(self):
        self.assertEqual(self.verify(now=10000, body=b"else").reason_code, "SIGNATURE_INVALID")

    def test_unknown_source_before_header(self):
        self.assertEqual(self.verify(source="other", header="bad").reason_code, "UNKNOWN_SOURCE")

    def test_denied_audit_key_id(self):
        for header, expected in [
            (self.header[:-1], "k"), (self.header + ",kid=x", ""),
            (self.header.replace("kid=k", "kid=BAD"), ""),
            (self.header + "a" * 256, ""),
        ]:
            self.assertEqual(self.verify(header).key_id, expected)

    def test_unknown_key_dummy_comparison(self):
        header = self.header.replace("kid=k", "kid=m")
        with patch.object(hmac, "digest", wraps=hmac.digest) as digest:
            with patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as comparison:
                result = self.verify(header)
        self.assertEqual(result.reason_code, "UNKNOWN_KEY_ID")
        self.assertEqual(result.key_id, "m")
        self.assertEqual(digest.call_args.args[0], bytes([90]) * 32)
        comparison.assert_called_once()

    def test_cross_source(self):
        self.doc["sources"]["other"] = [new_entry("k")]
        self.ring = self.load()
        self.policy.sources["other"] = SourceSpec("other", 30, frozenset(), frozenset())
        self.assertEqual(self.verify(source="other").reason_code, "SIGNATURE_INVALID")
        # Model a misrouted verifier with the same material. The signed source remains binding.
        self.ring["other"] = self.ring["shop"]
        self.assertEqual(self.verify(source="other").reason_code, "SIGNATURE_INVALID")

    def test_parse_only_after_authentication(self):
        from webhook_bridge import store
        db = self.path.with_name("inbox")
        store.init_db(db, self.policy, 100)
        with patch.object(store, "parse_payload", wraps=store.parse_payload) as parser:
            receipt = store.ingest_webhook(db, self.policy, self.ring, "shop", self.header,
                                           self.body + b"x", 100)
            self.assertEqual(receipt["reason_code"], "SIGNATURE_INVALID")
            parser.assert_not_called()
            receipt = store.ingest_webhook(db, self.policy, self.ring, "shop", self.header,
                                           self.body, 100)
            self.assertEqual(receipt["decision"], "schema_denied")
            parser.assert_called_once()


def reject_mode(mode):
    def test(self):
        self.path.chmod(mode)
        with self.assertRaises(auth.AuthConfigError):
            auth.load_secrets(self.path)
    return test


for mode in (0o644, 0o640, 0o660, 0o700, 0o200):
    setattr(AuthTests, f"test_mode_{mode:04o}", reject_mode(mode))


def reject_header(transform):
    def test(self):
        self.assertEqual(self.verify(transform(self.header)).reason_code, "MALFORMED_SIGNATURE_HEADER")
    return test


for name, transform in [
    ("leading_space", lambda h: " " + h), ("trailing_newline", lambda h: h + "\n"),
    ("space_separator", lambda h: h.replace(",", ", ")), ("repeated_field", lambda h: h + ",kid=k"),
    ("nonascii", lambda h: h.replace("t=100,", "t=١٠٠,", 1)),
    ("leading_zero", lambda h: h.replace("t=100,", "t=0100,", 1)),
    ("timestamp_overflow", lambda h: h.replace("t=100,", f"t={2**63},", 1)),
    ("negative_timestamp", lambda h: h.replace("t=100,", "t=-1,", 1)),
    ("kid_case", lambda h: h.replace("kid=k", "kid=K")),
    ("short_mac", lambda h: h[:-1]), ("uppercase_mac", lambda h: h[:-1] + "A"),
    ("too_long", lambda h: h * 4), ("reordered_fields", lambda h: ",".join(reversed(h.split(",")))),
]:
    setattr(AuthTests, "test_header_" + name, reject_header(transform))
