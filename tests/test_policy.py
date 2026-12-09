import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from webhook_bridge import policy


def document():
    return {
        "format_version": 1, "bridge_id": "test.bridge", "max_body_bytes": 2048,
        "sources": [{
            "source_id": "store-1", "max_skew_seconds": 30,
            "allowed_event_types": ["order:created"], "allowed_entity_types": ["order"],
        }],
    }


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name, "policy.json")
        self.doc = document()

    def load(self):
        self.path.write_text(json.dumps(self.doc))
        return policy.load_policy(self.path)

    def test_canonical_policy_digest(self):
        loaded = self.load()
        encoded = json.dumps(self.doc, separators=(",", ":"), sort_keys=True).encode()
        self.assertEqual(loaded.policy_sha256, hashlib.sha256(encoded).hexdigest())
        self.assertEqual(loaded.sources["store-1"].allowed_event_types, {"order:created"})

    def test_duplicate_source(self):
        self.doc["sources"] *= 2
        with self.assertRaises(policy.PolicyError):
            self.load()

    def test_checkout_modes(self):
        self.load()
        for mode in (0o644, 0o664):
            self.path.chmod(mode)
            self.assertEqual(policy.load_policy(self.path).max_body_bytes, 2048)

    def test_policy_boundaries(self):
        source = self.doc["sources"][0]
        for skew, limit in ((1, 1), (86400, 1048576)):
            self.doc["max_body_bytes"] = limit
            source["max_skew_seconds"] = skew
            self.assertEqual(self.load().sources["store-1"].max_skew_seconds, skew)

    def test_unique_source_limit(self):
        base = self.doc["sources"][0]
        self.doc["sources"] = [dict(base, source_id=f"s{i}") for i in range(32)]
        self.assertEqual(len(self.load().sources), 32)
        self.doc["sources"].append(dict(base, source_id="s32"))
        with self.assertRaises(policy.PolicyError):
            self.load()

    def test_symlink(self):
        self.load()
        link = self.path.with_suffix(".link")
        link.symlink_to(self.path)
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(link)

    def test_fifo(self):
        os.mkfifo(self.path)
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)

    def test_concurrent_growth(self):
        self.path.write_bytes(b"12345")
        fake_stat = os.stat_result((0o100644,) + (0,) * 9)
        with patch.object(os, "fstat", return_value=fake_stat), self.assertRaises(ValueError):
            policy.read_regular(self.path, 4)

    def test_file_size_limit(self):
        raw = json.dumps(self.doc).encode()
        self.path.write_bytes(raw.ljust(256 * 1024))
        self.assertEqual(policy.load_policy(self.path).bridge_id, "test.bridge")
        with self.path.open("ab") as stream:
            stream.write(b" ")
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)

    def test_json_depth_boundary(self):
        for limit in (8, 16):
            self.assertIsInstance(policy.strict_json("[" * limit + "]" * limit, limit), list)
            with self.assertRaises(ValueError):
                policy.strict_json("[" * (limit + 1) + "]" * (limit + 1), limit)

    def test_bom_rejected(self):
        self.path.write_bytes(json.dumps(self.doc).encode("utf-8-sig"))
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)

    def test_invalid_utf8(self):
        self.path.write_bytes(b"\xff")
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)

    def test_unknown_source_field(self):
        self.doc["sources"][0]["extra"] = None
        with self.assertRaises(policy.PolicyError):
            self.load()

    def test_input_duplicate(self):
        text = json.dumps(self.doc).replace('"format_version": 1', '"format_version":1,"format_version":1')
        self.path.write_text(text)
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)


def field_rejection(key, value, root):
    def test(self):
        target = self.doc if root else self.doc["sources"][0]
        target[key] = value
        with self.assertRaises(policy.PolicyError):
            self.load()
    return test


for name, key, value, root in [
    ("version_bool", "format_version", True, True),
    ("new_version", "format_version", 2, True),
    ("extra_field", "extra", "bad", True),
    ("empty_bridge", "bridge_id", "", True),
    ("uppercase_slug", "bridge_id", "A", True),
    ("slug_with_newline", "bridge_id", "a\n", True),
    ("long_slug", "bridge_id", "a" * 65, True),
    ("body_negative", "max_body_bytes", -1, True),
    ("body_zero", "max_body_bytes", 0, True),
    ("body_too_big", "max_body_bytes", 1048577, True),
    ("body_float", "max_body_bytes", 1.0, True),
    ("empty_sources", "sources", [], True),
    ("invalid_sources", "sources", {}, True),
    ("invalid_source_id", "source_id", "a:b", False),
    ("bool_skew", "max_skew_seconds", True, False),
    ("no_skew", "max_skew_seconds", 0, False),
    ("excessive_skew", "max_skew_seconds", 86401, False),
    ("no_events", "allowed_event_types", [], False),
    ("event_duplicate", "allowed_event_types", ["a", "a"], False),
    ("event_bad_character", "allowed_event_types", ["a@"], False),
    ("event_nonstring", "allowed_event_types", [True], False),
    ("event_count", "allowed_event_types", [f"e{i}" for i in range(65)], False),
    ("entity_bad_character", "allowed_entity_types", ["a:b"], False),
    ("entity_duplicate", "allowed_entity_types", ["a", "a"], False),
    ("entity_count", "allowed_entity_types", [f"e{i}" for i in range(33)], False),
]:
    setattr(PolicyTests, "test_" + name, field_rejection(key, value, root))
