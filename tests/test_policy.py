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

    def test_previous_policy_digest(self):
        loaded = self.load()
        self.assertEqual(loaded.policy_sha256,
                         "4e5a856a6410a01de2c6d70c19b187f1fa0c29a1b971f541d7bd04cd580c7b5a")
        self.assertEqual(loaded.sources["store-1"].ordering_namespace, "store-1")
        self.assertIsNone(loaded.sources["store-1"].poll)

    def test_namespace_default(self):
        spec = policy.SourceSpec("alpha", 1, frozenset(), frozenset())
        self.assertEqual(spec.ordering_namespace, "alpha")

    def test_namespace_explicit(self):
        source = self.doc["sources"][0]
        source["ordering_namespace"] = "inventory"
        spec = self.load().sources["store-1"]
        self.assertEqual(spec.ordering_namespace, "inventory")
        self.assertIsNone(spec.poll)

    def test_namespace_invalid(self):
        source = self.doc["sources"][0]
        for value in ("", None, False, 3, "Other", "a:b", "a" * 65):
            with self.subTest(namespace=value), self.assertRaises(policy.PolicyError):
                source["ordering_namespace"] = value
                self.load()

    def test_poll_optional_namespace(self):
        source = self.doc["sources"][0]
        source["poll"] = poll_options()
        spec = self.load().sources["store-1"]
        self.assertEqual(spec.ordering_namespace, "store-1")
        self.assertEqual(spec.poll, policy.PollSpec(4096, 10, 3, 500))

    def test_poll_closed_fields(self):
        source = self.doc["sources"][0]
        missing = poll_options()
        del missing["max_pages_per_run"]
        for obj in (None, [], missing, dict(poll_options(), redirects=True)):
            with self.subTest(obj=obj), self.assertRaises(policy.PolicyError):
                source["poll"] = obj
                self.load()

    def test_source_extensions_require_original_fields(self):
        source = self.doc["sources"][0]
        source.update(ordering_namespace="inventory", poll=poll_options())
        del source["allowed_event_types"]
        with self.assertRaises(policy.PolicyError):
            self.load()

    def test_poll_limits(self):
        for field, low, high in (("max_page_bytes", 1, 4194304), ("max_events_per_page", 1, 1000),
                                 ("max_pages_per_run", 1, 100), ("timeout_ms", 100, 30000)):
            options = poll_options()
            self.doc["sources"][0]["poll"] = options
            for valid in (low, high):
                options[field] = valid
                self.assertEqual(getattr(self.load().sources["store-1"].poll, field), valid)
            for invalid in (False, True, low - 1, high + 1, "1"):
                with self.subTest(field=field, value=invalid), self.assertRaises(policy.PolicyError):
                    options[field] = invalid
                    self.load()

    def test_delivery_defaults(self):
        defaults = self.load().delivery
        self.assertEqual((defaults.max_attempts, defaults.base_backoff_seconds,
                          defaults.max_backoff_seconds, defaults.lease_seconds,
                          defaults.batch_limit, defaults.target_timeout_ms), (5, 2, 300, 30, 50, 5000))

    def test_poll_policy_without_delivery(self):
        self.doc["sources"][0].update(poll=poll_options(), ordering_namespace="orders")
        raw = json.dumps(self.doc, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        loaded = self.load()
        self.assertEqual(loaded.policy_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(loaded.delivery, policy.DeliverySpec())

    def test_explicit_delivery_digest(self):
        old = self.load().policy_sha256
        self.doc["delivery"] = vars(policy.DeliverySpec()).copy()
        obj = self.load()
        self.assertNotEqual(old, obj.policy_sha256)
        expected = hashlib.sha256(json.dumps(self.doc, sort_keys=True, separators=(",", ":")).encode())
        self.assertEqual(obj.policy_sha256, expected.hexdigest())

    def test_delivery_closed_fields(self):
        defaults = vars(policy.DeliverySpec())
        for item in (None, [], {}, dict(defaults, max_delay=20), {k: v for k, v in defaults.items() if k != "lease_seconds"}):
            self.doc["delivery"] = item
            with self.subTest(item=item), self.assertRaises(policy.PolicyError):
                self.load()

    def test_delivery_limits(self):
        fields = (("max_attempts", 1, 20), ("base_backoff_seconds", 1, 3600),
                  ("max_backoff_seconds", 1, 86400), ("lease_seconds", 1, 3600),
                  ("batch_limit", 1, 500), ("target_timeout_ms", 100, 30000))
        for name, low, high in fields:
            settings = dict(vars(policy.DeliverySpec()), base_backoff_seconds=1, max_backoff_seconds=86400)
            self.doc["delivery"] = settings
            for value in (low, high):
                settings[name] = value
                self.assertEqual(getattr(self.load().delivery, name), value)
            for value in (low - 1, high + 1, True, False, str(low)):
                settings[name] = value
                with self.subTest(field=name, value=value), self.assertRaises(policy.PolicyError):
                    self.load()

    def test_delivery_backoff_bounds(self):
        self.doc["delivery"] = dict(vars(policy.DeliverySpec()), base_backoff_seconds=5,
                                    max_backoff_seconds=4)
        with self.assertRaises(policy.PolicyError):
            self.load()

    def test_delivery_backoff_schedule(self):
        spec = policy.DeliverySpec(base_backoff_seconds=3, max_backoff_seconds=14)
        self.assertEqual([spec.backoff_seconds(n) for n in (1, 2, 3, 4, 20, 10**12)],
                         [3, 6, 12, 14, 14, 14])
        for invalid in (0, -1, True, 1.0):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                spec.backoff_seconds(invalid)

    def test_input_duplicate(self):
        text = json.dumps(self.doc).replace('"format_version": 1', '"format_version":1,"format_version":1')
        self.path.write_text(text)
        with self.assertRaises(policy.PolicyError):
            policy.load_policy(self.path)


def poll_options():
    return {"max_page_bytes": 4096, "max_events_per_page": 10,
            "max_pages_per_run": 3, "timeout_ms": 500}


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
