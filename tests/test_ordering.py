"""Cross-ingress ordering, transactional checkpoints and ledger reconciliation."""

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from webhook_bridge import store
from webhook_bridge.auth import KeyEntry, sign_poll_response, sign_webhook
from webhook_bridge.policy import Policy, PollSpec, SourceSpec


class OrderingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name, "inbox")
        self.push = "orders_webhook"
        self.pull = "orders_api"
        sources = {
            source: SourceSpec(source, 60, frozenset({"changed"}), frozenset({"order", "invoice"}),
                               "orders", PollSpec(16384, 10, 3, 1000))
            for source in (self.push, self.pull)
        }
        self.policy = Policy("bridge", 4096, sources, "0" * 64)
        self.ring = {source: {"k": KeyEntry("active", os.urandom(32))} for source in sources}
        store.init_db(self.db, self.policy, 0)

    def event(self, key, seq, **fields):
        event = dict(idempotency_key=key, source_sequence=seq, event_type="changed", entity_type="order",
                     entity_id="42", data={}, occurred_at_unix=1)
        return dict(event, **fields)

    def webhook(self, key, seq, source=None, **fields):
        source = source or self.push
        raw = json.dumps(self.event(key, seq, **fields)).encode()
        signature = sign_webhook(self.ring, source, "k", 30, raw)
        return store.ingest_webhook(self.db, self.policy, self.ring, source, signature, raw, 31)

    def page(self, events, cursor=None, next_cursor="next"):
        raw = json.dumps(dict(events=events, has_more=False, next_cursor=next_cursor)).encode()
        header = sign_poll_response(self.ring, self.pull, "k", 29, cursor, raw)
        return store.apply_poll_page(self.db, self.policy, self.ring, self.pull, cursor, {cursor},
                                     raw, header, 32)

    def verify(self):
        return store.verify_ledger(self.db, self.policy)

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.db, isolation_level=None)) as conn:
            return conn.execute(statement, args).fetchall()

    def test_equal_sequence_is_superseded(self):
        self.webhook("one", 8)
        receipt = self.webhook("two", 8)
        self.assertEqual((receipt["decision"], receipt["reason_code"]), ("admitted", "SUPERSEDED_BY_NEWER_SEQUENCE"))
        self.assertEqual(self.sql("SELECT max_source_sequence,last_event_seq FROM entity_watermarks"), [(8, 1)])

    def test_stale_poll_shares_webhook_watermark(self):
        self.webhook("push", 8)
        receipt = self.page([self.event("first", 3), self.event("second", 9)])
        self.assertEqual((receipt["admitted_superseded"], receipt["admitted_pending"]), (1, 1))
        self.assertEqual(self.sql("SELECT ingress_kind, delivery_state FROM inbox_events ORDER BY event_seq"),
                         [("webhook", "pending"), ("poll", "superseded"), ("poll", "pending")])
        report = self.verify()
        self.assertEqual((report["tracked_entities"], report["pending_events"], report["superseded_events"]),
                         (1, 2, 1))

    def test_advancing_sequence_replaces_watermark(self):
        self.webhook("first", 4)
        self.webhook("next", 7)
        self.assertEqual(self.sql("SELECT * FROM entity_watermarks"), [("orders", "order", "42", 7, 2, 31)])
        self.assertEqual(self.verify()["pending_events"], 2)

    def test_default_namespaces_are_isolated(self):
        for source, spec in self.policy.sources.items():
            self.policy.sources[source] = replace(spec, ordering_namespace=None)
        self.webhook("push", 8)
        result = self.page([self.event("pull", 1)])
        self.assertEqual(result["admitted_pending"], 1)
        self.assertEqual(self.verify()["tracked_entities"], 2)

    def test_separate_entity_and_type(self):
        self.webhook("order", 9)
        self.webhook("invoice", 2, entity_type="invoice")
        self.webhook("other", 1, entity_id="24")
        report = self.verify()
        self.assertEqual((report["tracked_entities"], report["pending_events"]), (3, 3))

    def test_namespace_change_rejected_on_duplicate(self):
        self.webhook("first", 1)
        spec = self.policy.sources[self.push]
        self.policy.sources[self.push] = replace(spec, ordering_namespace="renamed")
        with self.assertRaisesRegex(store.StoreError, "source ordering_namespace changed"):
            self.webhook("first", 1)
        self.assertEqual(self.sql("SELECT duplicate_count FROM inbox_events"), [(0,)])

    def test_verify_changed_namespace_policy(self):
        self.webhook("first", 1)
        self.policy.sources[self.push] = replace(self.policy.sources[self.push], ordering_namespace="other")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_invalid_namespace_without_policy(self):
        self.webhook("first", 1)
        self.sql("UPDATE inbox_events SET ordering_namespace='!'")
        self.sql("UPDATE entity_watermarks SET ordering_namespace='!'")
        with self.assertRaises(store.StoreError):
            store.verify_ledger(self.db)

    def test_replay_mismatched_pending(self):
        self.webhook("first", 9)
        self.sql("UPDATE inbox_events SET delivery_state='superseded'")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_replay_mismatched_superseded(self):
        self.webhook("first", 9)
        self.webhook("stale", 6)
        self.sql("UPDATE inbox_events SET delivery_state='pending' WHERE event_seq=2")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_replay_admission_reason(self):
        self.webhook("first", 3)
        row = list(self.sql("SELECT * FROM admission_audit")[0])
        row[6] = "SUPERSEDED_BY_NEWER_SEQUENCE"
        self.sql("UPDATE admission_audit SET reason_code=?, chain_sha256=?", (row[6], store._chain(row[:-1])))
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_watermark_timestamp_tampered(self):
        self.webhook("first", 3)
        self.sql("UPDATE entity_watermarks SET updated_at_unix=updated_at_unix+1")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_missing_watermark(self):
        self.webhook("first", 3)
        self.sql("DELETE FROM entity_watermarks")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_cursor_invalid_token(self):
        self.page([self.event("first", 1)])
        self.sql("UPDATE source_cursors SET cursor='space here'")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_cursor_poll_disabled(self):
        self.page([self.event("first", 1)])
        self.policy.sources[self.pull] = replace(self.policy.sources[self.pull], poll=None)
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_cursor_wrong_audit_source(self):
        self.page([self.event("first", 1)])
        self.webhook("other", 5)
        self.sql("UPDATE source_cursors SET last_audit_seq=2, updated_at_unix=31")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_cursor_missing(self):
        self.page([self.event("first", 1)])
        self.sql("DELETE FROM source_cursors")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_cursor_event_counts(self):
        self.page([self.event("first", 1)])
        self.sql("UPDATE source_cursors SET events_examined=2")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_conflict_preflight_first_conflict(self):
        self.webhook("a", 1, source=self.pull)
        self.webhook("b", 2, source=self.pull)
        result = self.page([self.event("a", 1), self.event("new", 20),
                            self.event("b", 15), self.event("a-different", 4)])
        self.assertEqual(result["status"], "denied")
        self.assertEqual(self.sql("SELECT max_source_sequence,last_event_seq FROM entity_watermarks"), [(2, 2)])
        self.assertEqual(self.sql("SELECT idempotency_key,duplicate_count FROM inbox_events"), [("a", 0), ("b", 0)])
        self.assertEqual(self.sql("SELECT decision,idempotency_key FROM admission_audit WHERE audit_seq>=3"),
                         [("conflict_rejected", "b")])
        self.assertEqual(self.verify()["source_cursors"], {})

    def test_concurrent_checkpoint_reusing_opaque_cursor(self):
        self.page([self.event("first", 1)], next_cursor="a")
        cursor, generation, _ = store.poll_position(self.db, self.policy, self.pull)
        # Independent later runs may encounter a previously used opaque token.
        self.page([self.event("second", 2)], cursor="a", next_cursor="b")
        self.page([self.event("third", 3)], cursor="b", next_cursor="a")
        raw = json.dumps(dict(events=[self.event("fourth", 4)], has_more=False, next_cursor="c")).encode()
        sig = sign_poll_response(self.ring, self.pull, "k", 29, cursor, raw)
        before = self.verify()
        with self.assertRaisesRegex(store.StoreError, "concurrent cursor modification"):
            store.apply_poll_page(self.db, self.policy, self.ring, self.pull, cursor, {cursor},
                                  raw, sig, 32, expected_pages=generation)
        self.assertEqual(self.verify(), before)

    def test_transaction_rolls_back_mid_page(self):
        original = store._append
        def interrupt(conn, now, source, kid, decision, reason, raw_hash, event, event_seq):
            if event.idempotency_key == "two":
                raise RuntimeError("interrupted")
            return original(conn, now, source, kid, decision, reason, raw_hash, event, event_seq)
        with patch.object(store, "_append", side_effect=interrupt):
            with self.assertRaises(RuntimeError):
                self.page([self.event("one", 1), self.event("two", 2)])
        report = self.verify()
        self.assertEqual((report["inbox_events"], report["tracked_entities"], report["audit_records"]), (0, 0, 0))
        self.assertEqual(report["source_cursors"], {})
        retry = self.page([self.event("one", 1), self.event("two", 2)])
        self.assertEqual((retry["admitted_pending"], self.verify()["inbox_events"]), (2, 2))
