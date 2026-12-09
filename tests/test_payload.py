import hashlib
import json
import unittest
from dataclasses import replace

from webhook_bridge.payload import PayloadError, parse_payload
from webhook_bridge.policy import SourceSpec


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.obj = {
            "idempotency_key": "R:1", "event_type": "new", "entity_type": "order",
            "entity_id": "abc", "source_sequence": 1, "occurred_at_unix": 0, "data": {},
        }
        self.source = SourceSpec("shop", 30, frozenset({"new", "update"}),
                                 frozenset({"order", "invoice"}))

    def parse(self):
        return parse_payload(json.dumps(self.obj).encode(), self.source)

    def deny(self, raw, reason):
        with self.assertRaises(PayloadError) as ctx:
            parse_payload(raw, self.source)
        self.assertEqual(ctx.exception.reason_code, reason)

    def test_canonical_digest(self):
        self.obj["data"] = {"label": "café", "amount": "1.35", "values": [1, False, None]}
        obj = dict(self.obj, source_id="shop")
        expected = hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())
        result = self.parse()
        self.assertEqual(result.payload_sha256, expected.hexdigest())
        self.assertEqual(result.canonical_data_json, json.dumps(
            self.obj["data"], sort_keys=True, separators=(",", ":")
        ))

    def test_formatting_invariance(self):
        self.obj["data"] = {"v": "é"}
        different = json.dumps(self.obj, indent=4, sort_keys=True, ensure_ascii=False)
        self.assertEqual(self.parse(), parse_payload(different.encode(), self.source))

    def test_semantic_fields_bound(self):
        original = self.parse().payload_sha256
        changes = dict(idempotency_key="R:2", event_type="update", entity_type="invoice",
                       entity_id="ABC", source_sequence=2, occurred_at_unix=1, data={"q": 2})
        for field, change in changes.items():
            with self.subTest(field=field):
                saved = self.obj[field]
                self.obj[field] = change
                self.assertNotEqual(original, self.parse().payload_sha256)
                self.obj[field] = saved
        source = replace(self.source, source_id="elsewhere")
        self.assertNotEqual(original, parse_payload(json.dumps(self.obj).encode(), source).payload_sha256)

    def test_structure_depth(self):
        data = {}
        self.obj["data"] = data
        for _ in range(14):
            data["next"] = {}
            data = data["next"]
        self.parse()
        data["next"] = {}
        self.deny(json.dumps(self.obj).encode(), "INVALID_JSON_SYNTAX_OR_DEPTH")

    def test_escaped_whitespace(self):
        self.obj["data"] = {"note": "x\t\n\ry"}
        self.assertEqual(json.loads(self.parse().canonical_data_json), self.obj["data"])

    def test_unicode_scalar_edges(self):
        self.obj["data"] = {"values": ["\ufdcf", "\ufdf0", "\U0010fffd", "😀"]}
        self.assertEqual(json.loads(self.parse().canonical_data_json), self.obj["data"])

    def test_noncharacter_in_key(self):
        self.obj["data"] = {"nested": [{"\uFFFF": None}]}
        self.deny(json.dumps(self.obj).encode(), "INVALID_EVENT_ENVELOPE")

    def test_envelope_boundaries(self):
        self.obj.update(idempotency_key="a" * 128, entity_id="b" * 128,
                        source_sequence=2**63 - 1, occurred_at_unix=2**63 - 1)
        self.assertEqual(self.parse().entity_id, "b" * 128)

    def test_missing_field(self):
        del self.obj["entity_id"]
        self.deny(json.dumps(self.obj).encode(), "INVALID_EVENT_ENVELOPE")


def invalid_field(field, value, reason):
    def test(self):
        self.obj[field] = value
        self.deny(json.dumps(self.obj).encode(), reason)
    return test


for name, field, value in [
    ("extra_field", "extra", 1), ("boolean_id", "entity_id", True),
    ("bad_key_prefix", "idempotency_key", ":a"), ("long_key", "idempotency_key", "a" * 129),
    ("unicode_id", "entity_id", "é"), ("entity_id_newline", "entity_id", "a\n"),
    ("sequence_zero", "source_sequence", 0), ("sequence_overflow", "source_sequence", 2**63),
    ("bool_sequence", "source_sequence", True), ("negative_occurrence", "occurred_at_unix", -1),
    ("occurrence_overflow", "occurred_at_unix", 2**63),
    ("array_data", "data", []), ("null_data", "data", None), ("event_type_number", "event_type", 1),
    ("surrogate", "data", {"note": ["\ud800"]}), ("control", "data", {"note": "\x01"}),
    ("vertical_tab", "data", {"note": "\x0b"}), ("form_feed", "data", {"note": "\x0c"}),
    ("unit_separator", "data", {"note": "\x1f"}), ("noncharacter", "data", {"note": "\ufdd0"}),
    ("plane_end", "data", {"note": "\U0001fffe"}),
]:
    setattr(PayloadTests, "test_" + name, invalid_field(field, value, "INVALID_EVENT_ENVELOPE"))

for field in ["event_type", "entity_type"]:
    setattr(PayloadTests, "test_unsupported_" + field,
            invalid_field(field, "unknown", "UNSUPPORTED_EVENT_OR_ENTITY_TYPE"))

for name, value in [("nested_float", 3.125), ("nan", float("nan")),
                    ("infinity", float("inf")), ("minus_infinity", float("-inf"))]:
    setattr(PayloadTests, "test_" + name, invalid_field("data", {"n": value}, "INVALID_JSON_SYNTAX_OR_DEPTH"))


def invalid_raw(raw, reason):
    def test(self):
        self.deny(raw, reason)
    return test


for name, raw, reason in [
    ("bom", b"\xef\xbb\xbf{}", "INVALID_UTF8_OR_FRAMING"),
    ("nul", b"{}\x00", "INVALID_UTF8_OR_FRAMING"),
    ("utf8", b"\xff", "INVALID_UTF8_OR_FRAMING"),
    ("broken_json", b"{", "INVALID_JSON_SYNTAX_OR_DEPTH"),
    ("duplicate_nested", b'{"data":{"x":1,"x":2}}', "INVALID_JSON_SYNTAX_OR_DEPTH"),
    ("extreme_depth", b"[" * 2000 + b"]" * 2000, "INVALID_JSON_SYNTAX_OR_DEPTH"),
    ("root_list", b"[]", "INVALID_EVENT_ENVELOPE"),
]:
    setattr(PayloadTests, "test_" + name, invalid_raw(raw, reason))
