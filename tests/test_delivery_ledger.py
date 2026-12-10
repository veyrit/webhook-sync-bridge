"""Independent evidence for delivery audit replay and its materialized inbox/DLQ."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from webhook_bridge import store
from webhook_bridge.auth import KeyEntry, sign_webhook
from webhook_bridge.policy import Policy, SourceSpec


class DeliveryLedgerTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(private.cleanup)
        self.db = Path(private.name, "db")
        source = SourceSpec("src", 30, frozenset({"created"}), frozenset({"thing"}))
        self.policy = Policy("bridge", 4096, {"src": source}, "0" * 64)
        self.keys = {"src": {"k": KeyEntry("active", os.urandom(32))}}
        store.init_db(self.db, self.policy, 1)
        self.admit(1)

    def admit(self, seq, entity="x"):
        raw = json.dumps({"event_type": "created", "entity_type": "thing", "entity_id": entity,
                          "idempotency_key": f"e{seq}", "source_sequence": seq,
                          "occurred_at_unix": 1, "data": {}}).encode()
        sig = sign_webhook(self.keys, "src", "k", 5, raw)
        return store.ingest_webhook(self.db, self.policy, self.keys, "src", sig, raw, 5)

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.db, isolation_level=None)) as conn:
            return conn.execute(statement, args).fetchall()

    @staticmethod
    def digest(fields):
        parts = [b"webhook-bridge:v1:delivery-audit", *(str(field).encode("utf-8") for field in fields)]
        return hashlib.sha256(b"".join(len(p).to_bytes(4, "big") + p for p in parts)).hexdigest()

    def rehash(self):
        previous = "0" * 64
        for record in self.sql("SELECT * FROM delivery_audit ORDER BY delivery_audit_seq"):
            head = self.digest((*record[:-2], previous))
            self.sql("UPDATE delivery_audit SET prev_chain_sha256=?, chain_sha256=? WHERE delivery_audit_seq=?",
                     (previous, head, record[0]))
            previous = head

    def claim(self, now=10):
        return store.claim_next_delivery(self.db, self.policy, "issuer", now)

    def settle(self, claim, outcome, status, reason="", now=11):
        store.settle_delivery(self.db, self.policy, claim.event_seq, "issuer", claim.lease_token,
                              claim.attempt_number, now, outcome, status, reason)

    def reject(self, message=None):
        for policy in (None, self.policy):
            with self.subTest(with_policy=policy is not None):
                with self.assertRaisesRegex(store.StoreError, message or "."):
                    store.verify_ledger(self.db, policy)

    def test_independent_delivery_chain(self):
        self.settle(self.claim(), "retryable", 503, "TARGET_HTTP_5XX")
        self.settle(self.claim(13), "delivered", 204, now=14)
        previous = "0" * 64
        for index, row in enumerate(self.sql("SELECT * FROM delivery_audit ORDER BY delivery_audit_seq"), 1):
            self.assertEqual((row[0], row[-2]), (index, previous))
            previous = self.digest(row[:-1])
            self.assertEqual(row[-1], previous)
        for policy in (None, self.policy):
            report = store.verify_ledger(self.db, policy)
            self.assertEqual(report["delivery_head_chain_sha256"], previous)
            self.assertEqual(report["delivery_audit_records"], 4)
            self.assertEqual(report["delivery_states"], dict(delivered=1, in_flight=0, retry_scheduled=0,
                                                            pending=0, dead_lettered=0, superseded=0))
            self.assertEqual(report["dlq_events"], 0)

    def test_causal_order(self):
        self.admit(2)
        self.settle(self.claim(), "delivered", 200)
        self.settle(self.claim(12), "delivered", 200, now=13)
        # Both rows end up delivered. Only the ordering of their two complete histories changes.
        self.sql("UPDATE delivery_audit SET delivery_audit_seq=delivery_audit_seq+4")
        self.sql("UPDATE delivery_audit SET delivery_audit_seq=CASE WHEN delivery_audit_seq<=6 "
                 "THEN delivery_audit_seq-2 ELSE delivery_audit_seq-6 END")
        self.rehash()
        self.reject("lease bypassed")

    def test_claim_due(self):
        self.settle(self.claim(), "retryable", 429, "TARGET_HTTP_429")
        self.claim(13)
        self.sql("UPDATE delivery_audit SET recorded_at_unix=12, lease_expires_at_unix=42 WHERE delivery_audit_seq=3")
        self.sql("UPDATE inbox_events SET lease_expires_at_unix=42")
        self.rehash()
        self.reject("ineligible")

    def test_lease_duration(self):
        self.claim()
        self.sql("UPDATE delivery_audit SET lease_expires_at_unix=41")
        self.sql("UPDATE inbox_events SET lease_expires_at_unix=41")
        self.rehash()
        self.assertEqual(store.verify_ledger(self.db)["delivery_audit_records"], 1)
        with self.assertRaisesRegex(store.StoreError, "invalid lease duration"):
            store.verify_ledger(self.db, self.policy)

    def test_lease_duration_universal_limit(self):
        self.claim()
        self.sql("UPDATE delivery_audit SET lease_expires_at_unix=10")
        self.sql("UPDATE inbox_events SET lease_expires_at_unix=10")
        self.rehash()
        self.reject()

    def test_attempt_number(self):
        self.claim()
        self.sql("UPDATE delivery_audit SET attempt_number=2")
        self.sql("UPDATE inbox_events SET attempt_count=2")
        self.rehash()
        self.reject("lease acquisition")

    def test_settlement_token(self):
        self.settle(self.claim(), "delivered", 201)
        self.sql("UPDATE delivery_audit SET lease_token=? WHERE transition='delivered'", (os.urandom(16).hex(),))
        self.rehash()
        self.reject("outstanding lease")

    def test_settlement_owner(self):
        self.settle(self.claim(), "delivered", 200)
        self.sql("UPDATE delivery_audit SET worker_id='other' WHERE transition='delivered'")
        self.rehash()
        self.reject("worker does not own")

    def test_early_recovery(self):
        lease = self.claim()
        store.recover_expired_leases(self.db, self.policy, "rescuer", lease.lease_expires_at_unix)
        self.sql("UPDATE delivery_audit SET recorded_at_unix=39,next_attempt_at_unix=41 WHERE transition='lease_recovered'")
        self.sql("UPDATE inbox_events SET next_attempt_at_unix=41")
        self.rehash()
        self.reject("invalid expired lease")

    def test_retry_delay(self):
        self.settle(self.claim(), "retryable", 0, "TARGET_TIMEOUT")
        self.sql("UPDATE delivery_audit SET next_attempt_at_unix=14 WHERE transition='retry_scheduled'")
        self.sql("UPDATE inbox_events SET next_attempt_at_unix=14")
        self.rehash()
        self.assertEqual(store.verify_ledger(self.db)["delivery_states"]["retry_scheduled"], 1)
        with self.assertRaisesRegex(store.StoreError, "invalid retry schedule"):
            store.verify_ledger(self.db, self.policy)
        # Even without the policy, the first backoff cannot exceed any allowed base.
        self.sql("UPDATE delivery_audit SET next_attempt_at_unix=3612 WHERE transition='retry_scheduled'")
        self.sql("UPDATE inbox_events SET next_attempt_at_unix=3612")
        self.rehash()
        self.reject("invalid retry schedule")

    def test_exhaustion_limit(self):
        original = self.policy
        self.policy = replace(original, delivery=replace(original.delivery, max_attempts=1))
        self.settle(self.claim(), "retryable", 500, "TARGET_HTTP_5XX")
        self.assertEqual(store.verify_ledger(self.db)["dlq_events"], 1)
        with self.assertRaisesRegex(store.StoreError, "invalid dead-letter transition"):
            store.verify_ledger(self.db, original)

    def test_state_projection(self):
        self.claim()
        for field, bad in [("delivery_state", "pending"), ("attempt_count", 2), ("lease_token", ""),
                           ("delivered_at_unix", 15), ("dlq_count", 1)]:
            with self.subTest(field=field):
                old = self.sql(f"SELECT {field} FROM inbox_events")[0][0]
                self.sql(f"UPDATE inbox_events SET {field}=?", (bad,))
                self.reject("inbox delivery fields")
                self.sql(f"UPDATE inbox_events SET {field}=?", (old,))

    def test_superseded_fields(self):
        self.admit(3)
        self.admit(2)
        self.sql("UPDATE inbox_events SET last_http_status=204 WHERE delivery_state='superseded'")
        self.reject()

    def test_missing_dlq(self):
        self.settle(self.claim(), "permanent", 422, "TARGET_HTTP_4XX")
        self.sql("DELETE FROM dead_letter_queue")
        self.reject("dead-letter queue")

    def test_injected_dlq(self):
        self.sql("INSERT INTO dead_letter_queue VALUES (1,11,1,'PERMANENT_TARGET_REJECTION','TARGET_HTTP_4XX',422,1)")
        self.reject("dead-letter queue")

    def test_delivery_chain(self):
        self.claim()
        self.sql("UPDATE delivery_audit SET chain_sha256=?", ("0" * 64,))
        self.reject("broken delivery audit chain")

    def test_delivery_chain_sequence(self):
        self.claim()
        self.sql("UPDATE delivery_audit SET delivery_audit_seq=2")
        self.rehash()
        self.reject("broken delivery audit chain")

    def test_http_code_reason(self):
        self.settle(self.claim(), "retryable", 425, "TARGET_HTTP_425")
        self.sql("UPDATE delivery_audit SET http_status=422 WHERE transition='retry_scheduled'")
        self.sql("UPDATE inbox_events SET last_http_status=422")
        self.rehash()
        self.reject()

    def test_dlq_generations(self):
        claim = self.claim()
        self.settle(claim, "permanent", 422, "TARGET_HTTP_4XX")
        store.replay_dlq(self.db, self.policy, claim.event_seq, "operator", 12)
        self.settle(self.claim(12), "permanent", 302, "TARGET_REDIRECT_FORBIDDEN", now=13)
        for policy in (None, self.policy):
            report = store.verify_ledger(self.db, policy)
            self.assertEqual((report["delivery_audit_records"], report["dlq_events"]), (5, 1))
        self.sql("UPDATE dead_letter_queue SET replay_generation=1")
        self.reject()
