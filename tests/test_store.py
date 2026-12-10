"""Persistence, independent chain framing, filesystem and transaction boundaries."""

import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from dataclasses import replace
from multiprocessing import get_context
from pathlib import Path
from unittest.mock import patch

from webhook_bridge import store
from webhook_bridge.auth import KeyEntry, sign_webhook
from webhook_bridge.policy import Policy, SourceSpec

DENIED = (store.StoreError, OSError, sqlite3.DatabaseError)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "inbox"
        src = SourceSpec("orders", 60, frozenset({"changed"}), frozenset({"order"}))
        self.policy = Policy("bridge", 4096, {"orders": src}, "0" * 64)
        self.ring = {"orders": {"key": KeyEntry("active", os.urandom(32))}}
        self.event = dict(idempotency_key="request", entity_id="item", event_type="changed",
                          entity_type="order", occurred_at_unix=0, source_sequence=1,
                          data={"amount": "2.50"})
        self.raw = json.dumps(self.event).encode()
        self.header = self.sign(self.raw)
        self.init = store.init_db(self.db, self.policy, 2)

    def sign(self, raw):
        return sign_webhook(self.ring, "orders", "key", 10, raw)

    def ingest(self, raw=None, *, source="orders", signature=None, now=11):
        raw = self.raw if raw is None else raw
        signature = self.sign(raw) if signature is None else signature
        return store.ingest_webhook(self.db, self.policy, self.ring, source, signature, raw, now)

    def verify(self):
        return store.verify_ledger(self.db, self.policy)

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.db, isolation_level=None)) as conn:
            return conn.execute(statement, args).fetchall()

    def test_exclusive_creation(self):
        original = self.db.read_bytes()
        with self.assertRaises(FileExistsError):
            store.init_db(self.db, self.policy, 3)
        self.assertEqual(self.db.read_bytes(), original)

    def test_mode_and_meta(self):
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
        self.assertEqual(self.init, dict(bridge_id="bridge", policy_sha256="0" * 64, schema_version=1))
        self.assertEqual(self.sql("SELECT * FROM bridge_meta"), [(1, "bridge", "0" * 64, 2)])
        self.assertEqual(self.sql("PRAGMA user_version"), [(1,)])

    def test_empty_chain(self):
        result = self.verify()
        self.assertEqual((result["audit_records"], result["head_chain_sha256"]), (0, "0" * 64))
        self.assertEqual(result["inbox_events"], 0)
        self.assertEqual(sum(result["decisions"].values()), 0)

    def test_uri_filename(self):
        odd = self.root / "é?mode=ro#inbox%"
        store.init_db(odd, self.policy, 0)
        self.assertEqual(store.verify_ledger(odd)["bridge_id"], "bridge")
        self.assertTrue(odd.is_file())

    def test_parent_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.root)
        with self.assertRaises(DENIED):
            store.verify_ledger(link / self.db.name)
        with self.assertRaises(DENIED):
            store.init_db(link / "other", self.policy, 0)
        self.assertFalse((self.root / "other").exists())

    def test_database_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.db)
        with self.assertRaises(DENIED):
            store.verify_ledger(link)

    def test_database_hardlink(self):
        os.link(self.db, self.root / "alias")
        with self.assertRaises(DENIED):
            self.ingest()
        with self.assertRaises(DENIED):
            self.verify()

    def test_bad_header(self):
        self.db.write_bytes(b"not sqlite" * 10)
        with self.assertRaises(store.StoreError):
            self.ingest()

    def test_preexisting_wal_format(self):
        self.sql("PRAGMA journal_mode=WAL")
        with self.assertRaises(store.StoreError):
            self.verify()
        self.assertFalse(Path(str(self.db) + "-shm").exists())

    def test_permissions_0644(self):
        self.db.chmod(0o644)
        with self.assertRaises(store.StoreError):
            self.ingest()
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_read_only_file(self):
        self.ingest()
        self.db.chmod(0o400)
        before = self.db.stat()
        self.assertEqual(self.verify()["audit_records"], 1)
        self.assertEqual(self.db.stat().st_mtime_ns, before.st_mtime_ns)
        with self.assertRaises(DENIED):
            self.ingest()

    def test_reject_sidecars(self):
        for suffix in ("-wal", "-shm"):
            with self.subTest(suffix=suffix):
                path = Path(str(self.db) + suffix)
                path.touch(0o600)
                with self.assertRaises(store.StoreError):
                    self.verify()
                with self.assertRaises(store.StoreError):
                    self.ingest()
                path.unlink()

    def test_reject_sidecar_symlinks(self):
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                path = Path(str(self.db) + suffix)
                path.symlink_to(self.root / "absent")
                with self.assertRaises(store.StoreError):
                    self.verify()
                with self.assertRaises(store.StoreError):
                    self.ingest()
                path.unlink()

    def test_exclusive_rejects_orphan_journal(self):
        new = self.root / "new"
        (self.root / "new-journal").touch(0o600)
        with self.assertRaises(store.StoreError):
            store.init_db(new, self.policy, 0)
        self.assertFalse(new.exists())

    def test_preexisting_trigger(self):
        self.sql("CREATE TRIGGER surprise AFTER INSERT ON inbox_events BEGIN DELETE FROM bridge_meta; END")
        with self.assertRaises(store.StoreError):
            self.ingest()
        self.assertEqual(len(self.sql("SELECT * FROM bridge_meta")), 1)

    def test_wrong_version(self):
        self.sql("PRAGMA user_version = 3")
        with self.assertRaises(store.StoreError):
            self.ingest()

    def test_schema_drift(self):
        self.sql("ALTER TABLE inbox_events ADD COLUMN other TEXT")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_policy_bridge_mismatch(self):
        self.policy = replace(self.policy, bridge_id="different")
        with self.assertRaises(store.StoreError):
            self.ingest()
        with self.assertRaises(store.StoreError):
            self.verify()
        self.assertEqual(store.verify_ledger(self.db)["audit_records"], 0)

    def test_admission(self):
        receipt = self.ingest()
        self.assertEqual((receipt["decision"], receipt["reason_code"]), ("admitted", "ACCEPTED"))
        self.assertEqual((receipt["event_seq"], receipt["audit_seq"]), (1, 1))
        self.assertEqual(self.sql("SELECT key_id,signature_timestamp,admitted_at_unix,"
                                  "duplicate_count,delivery_state,canonical_data_json FROM inbox_events"),
                         [("key", 10, 11, 0, "pending", '{"amount":"2.50"}')])
        self.assertEqual(self.verify()["inbox_events"], 1)

    def test_restart_replay(self):
        first = self.ingest()
        padded = b" \n" + self.raw + b"\t"
        second = self.ingest(padded)
        self.assertEqual(second["event_seq"], first["event_seq"])
        self.assertEqual(second["reason_code"], "DUPLICATE_IDEMPOTENT_REPLAY")
        self.assertEqual(second["audit_seq"], 2)
        self.assertEqual(self.sql("SELECT duplicate_count FROM inbox_events"), [(1,)])
        result = self.verify()
        self.assertEqual(result["head_chain_sha256"], second["chain_sha256"])
        self.assertEqual((result["audit_records"], result["inbox_events"], result["duplicate_replays"]),
                         (2, 1, 1))

    def test_conflict_preserves_inbox(self):
        self.ingest()
        original = self.sql("SELECT * FROM inbox_events")
        receipt = self.ingest(json.dumps(dict(self.event, entity_id="changed")).encode())
        self.assertEqual(receipt["reason_code"], "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
        self.assertEqual(receipt["decision"], "conflict_rejected")
        self.assertIsNone(receipt["event_seq"])
        self.assertEqual(self.sql("SELECT * FROM inbox_events"), original)
        self.assertEqual(self.verify()["decisions"]["conflict_rejected"], 1)

    def test_denied_audit_contains_only_hash_and_safe_metadata(self):
        self.ingest(b"non-json", signature="raw invalid header")
        self.ingest(b"non-json")
        rows = self.sql("SELECT idempotency_key,payload_sha256,key_id,decision,raw_body_sha256 "
                        "FROM admission_audit ORDER BY audit_seq")
        raw_digest = hashlib.sha256(b"non-json").hexdigest()
        self.assertEqual(rows, [("", "", "", "auth_denied", raw_digest),
                                ("", "", "key", "schema_denied", raw_digest)])
        self.assertEqual(self.verify()["inbox_events"], 0)

    def test_chain_frame_independent(self):
        self.ingest()
        self.ingest()
        head = "0" * 64
        for row in self.sql("SELECT * FROM admission_audit ORDER BY audit_seq"):
            self.assertEqual(row[-2], head)
            frames = [b"webhook-bridge:v1:audit"] + [str(value).encode() for value in row[:-1]]
            head = hashlib.sha256(b"".join(len(f).to_bytes(4, "big") + f for f in frames)).hexdigest()
            self.assertEqual(head, row[-1])
        self.assertEqual(self.verify()["head_chain_sha256"], head)

    def test_unknown_source(self):
        receipt = self.ingest(source="new")
        self.assertEqual(receipt["reason_code"], "UNKNOWN_SOURCE")
        self.assertEqual(receipt["source_id"], "new")

    def test_unsafe_source_text(self):
        self.ingest(source="untrusted\ntext")
        self.assertEqual(self.sql("SELECT source_id FROM admission_audit"), [("",)])

    def test_failed_audit_rolls_back_admission(self):
        with patch.object(store, "_append", side_effect=RuntimeError("injected write failure")):
            with self.assertRaises(RuntimeError):
                self.ingest()
        self.assertEqual(self.verify()["inbox_events"], 0)
        self.assertEqual(self.ingest()["event_seq"], 1)

    def test_concurrent_replays(self):
        args = self.db, self.policy, self.ring, "orders", self.header, self.raw, 11
        with ProcessPoolExecutor(2, mp_context=get_context("fork")) as workers:
            receipts = [workers.submit(store.ingest_webhook, *args) for _ in range(6)]
            seqs = sorted(f.result()["audit_seq"] for f in receipts)
        self.assertEqual(seqs, list(range(1, 7)))
        self.assertEqual(self.verify()["duplicate_replays"], 5)

    def test_chain_tamper(self):
        self.ingest()
        self.sql("UPDATE admission_audit SET chain_sha256=?", ("1" * 64,))
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_chain_gap(self):
        self.ingest()
        self.ingest()
        self.sql("DELETE FROM admission_audit WHERE audit_seq=1")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_replaced_inbox_digest(self):
        self.ingest()
        self.sql("UPDATE inbox_events SET payload_sha256=?", ("1" * 64,))
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_altered_inbox_data(self):
        self.ingest()
        self.sql("UPDATE inbox_events SET canonical_data_json='{}'")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_replaced_duplicate_count(self):
        self.ingest()
        self.ingest()
        self.sql("UPDATE inbox_events SET duplicate_count=0")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_missing_inbox_row(self):
        self.ingest()
        self.sql("DELETE FROM inbox_events")
        with self.assertRaises(store.StoreError):
            self.verify()

        # Even removal of the matching watermark cannot hide a missing admission.
        self.sql("DELETE FROM entity_watermarks")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_missing_admission(self):
        self.ingest()
        self.sql("DELETE FROM admission_audit")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_config_mismatch(self):
        self.ring.clear()
        with self.assertRaises(ValueError):
            self.ingest(signature="bad")
        self.assertEqual(self.verify()["audit_records"], 0)

    def test_oversize_never_audited(self):
        with self.assertRaises(store.StoreError):
            self.ingest(raw=b"x" * (self.policy.max_body_bytes + 1))
        self.assertEqual(self.verify()["audit_records"], 0)

    def test_same_idempotency_key_on_distinct_sources(self):
        self.policy.sources["other"] = replace(self.policy.sources["orders"], source_id="other")
        self.ring["other"] = {"key": KeyEntry("active", os.urandom(32))}
        self.ingest()
        header = sign_webhook(self.ring, "other", "key", 10, self.raw)
        self.ingest(source="other", signature=header)
        self.ingest(source="other", signature=header)
        self.assertEqual(self.sql("SELECT source_id,duplicate_count FROM inbox_events ORDER BY event_seq"),
                         [("orders", 0), ("other", 1)])
        self.assertEqual(self.verify()["inbox_events"], 2)
        self.sql("UPDATE inbox_events SET duplicate_count=1-duplicate_count")
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_invalid_bridge_identity_without_policy(self):
        self.sql("UPDATE bridge_meta SET bridge_id='invalid id'")
        with self.assertRaises(store.StoreError):
            store.verify_ledger(self.db)

    def test_rehashed_denial_with_raw_data(self):
        self.ingest(signature="malformed")
        row = list(self.sql("SELECT * FROM admission_audit")[0])
        row[7] = "unvalidated body"
        row[-1] = store._chain(row[:-1])
        self.sql("UPDATE admission_audit SET raw_body_sha256=?,chain_sha256=?", (row[7], row[-1]))
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_rehashed_misplaced_first_record(self):
        self.ingest()
        row = list(self.sql("SELECT * FROM admission_audit")[0])
        row[0] = 2
        row[-1] = store._chain(row[:-1])
        self.sql("UPDATE admission_audit SET audit_seq=?,chain_sha256=?", (row[0], row[-1]))
        with self.assertRaises(store.StoreError):
            self.verify()

    def test_recover_interrupted_rollback_journal(self):
        self.ingest()
        crash = """
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("PRAGMA cache_size=1")
conn.execute("BEGIN IMMEDIATE")
conn.execute("UPDATE inbox_events SET canonical_data_json=?", ("x" * 32768,))
os._exit(19)
"""
        interrupted = subprocess.run([sys.executable, "-I", "-B", "-c", crash, self.db],
                                     cwd=self.root, check=False)
        self.assertEqual(interrupted.returncode, 19)
        journal = Path(str(self.db) + "-journal")
        self.assertTrue(journal.is_file())
        self.assertEqual(self.ingest()["decision"], "duplicate_ignored")
        self.assertEqual(self.verify()["audit_records"], 2)
        self.assertFalse(journal.exists())

    def test_legacy_store_rejected_without_changes(self):
        legacy = self.root / "step1"
        legacy.touch(mode=0o600)
        with closing(sqlite3.connect(legacy)) as conn:
            conn.execute(store.SCHEMA["bridge_meta"])
            ddl = store.SCHEMA["inbox_events"]
            start = ddl.index("        ingress_kind")
            end = ddl.index("        duplicate_count")
            conn.execute(ddl[:start] + "        delivery_state TEXT NOT NULL CHECK (delivery_state IN ('pending')),\n" + ddl[end:])
            conn.execute(store.SCHEMA["admission_audit"])
            conn.execute("INSERT INTO bridge_meta VALUES (1, 'bridge', ?, 2)", ("0" * 64,))
            conn.execute("PRAGMA user_version=1")
            conn.commit()
        before = legacy.read_bytes()
        legacy.chmod(0o400)
        with self.assertRaisesRegex(store.StoreError, "schema"):
            store.verify_ledger(legacy, self.policy)
        self.assertEqual(legacy.read_bytes(), before)
        legacy.chmod(0o600)
        with self.assertRaisesRegex(store.StoreError, "schema"):
            store.ingest_webhook(legacy, self.policy, self.ring, "orders", self.header, self.raw, 11)
        self.assertEqual(legacy.read_bytes(), before)

    def step3_event(self, key, sequence, entity="item"):
        doc = dict(self.event, idempotency_key=key, source_sequence=sequence, entity_id=entity)
        return self.ingest(json.dumps(doc).encode())["event_seq"]

    def claim(self, now=12, worker="worker", seen=()):
        return store.claim_next_delivery(self.db, self.policy, worker, now, seen)

    def settle(self, claim, outcome="delivered", status=200, error="", now=12, **changes):
        args = dict(event_seq=claim.event_seq, worker_id="worker", lease_token=claim.lease_token,
                    attempt_number=claim.attempt_number, now_unix=now, outcome=outcome,
                    http_status=status, error_code=error)
        return store.settle_delivery(self.db, self.policy, **(args | changes))

    def test_step2_schema_rejected_without_changes(self):
        legacy = self.root / "step2"
        legacy.touch(mode=0o600)
        with closing(sqlite3.connect(legacy)) as conn:
            for name, ddl in store.SCHEMA.items():
                if name in ("dead_letter_queue", "delivery_audit"):
                    continue
                if name == "inbox_events":
                    start = ddl.index("        delivery_state ")
                    end = ddl.index("        UNIQUE ")
                    ddl = (ddl[:start]
                           + "        delivery_state TEXT NOT NULL CHECK (delivery_state IN ('pending', 'superseded')),\n"
                           + "        duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),\n"
                           + ddl[end:])
                conn.execute(ddl)
            conn.execute("INSERT INTO bridge_meta VALUES (1, 'bridge', ?, 2)", ("0" * 64,))
            conn.execute("PRAGMA user_version=1")
            conn.commit()
        before = legacy.read_bytes()
        with self.assertRaisesRegex(store.StoreError, "schema"):
            store.verify_ledger(legacy)
        with self.assertRaisesRegex(store.StoreError, "schema"):
            store.claim_next_delivery(legacy, self.policy, "worker", 12)
        self.assertEqual(legacy.read_bytes(), before)

    def test_first_lease(self):
        event_seq = self.step3_event("first", 1)
        claim = self.claim()
        self.assertEqual((claim.event_seq, claim.attempt_number, claim.lease_expires_at_unix),
                         (event_seq, 1, 42))
        self.assertRegex(claim.lease_token, r"^[0-9a-f]{32}$")
        self.assertEqual(self.sql("SELECT attempt_count,lease_owner,lease_token,lease_expires_at_unix "
                                  "FROM inbox_events"), [(1, "worker", claim.lease_token, 42)])
        self.assertEqual(self.sql("SELECT reason_code,lease_token FROM delivery_audit"),
                         [("LEASE_ACQUIRED", claim.lease_token)])

    def test_causal_predecessor_blocks_until_delivered(self):
        first = self.step3_event("first", 1)
        second = self.step3_event("second", 2)
        other = self.step3_event("other", 1, entity="unrelated")
        inflight = self.claim()
        self.assertEqual(inflight.event_seq, first)
        independent = self.claim()
        self.assertIsNotNone(independent)
        self.assertEqual(independent.event_seq, other)
        self.settle(independent)
        self.assertIsNone(self.claim())
        self.settle(inflight, "retryable", 408, "TARGET_HTTP_408")
        available = self.step3_event("during-retry", 2, entity="unrelated")
        while_retrying = self.claim(13)
        self.assertIsNotNone(while_retrying)
        self.assertEqual(while_retrying.event_seq, available)
        self.settle(while_retrying, now=13)
        self.assertIsNone(self.claim(13))
        again = self.claim(14)
        self.assertEqual((again.event_seq, again.attempt_number), (first, 2))
        self.settle(again, "permanent", 422, "TARGET_HTTP_4XX", now=14)
        available = self.step3_event("during-dlq", 3, entity="unrelated")
        while_dead = self.claim(15)
        self.assertIsNotNone(while_dead)
        self.assertEqual(while_dead.event_seq, available)
        self.settle(while_dead, now=15)
        self.assertIsNone(self.claim(99))
        store.replay_dlq(self.db, self.policy, first, "operator", 99)
        replay = self.claim(99)
        self.assertEqual(replay.event_seq, first)
        self.settle(replay, now=99)
        self.assertEqual(self.claim(99).event_seq, second)

    def test_seen_in_run(self):
        self.step3_event("first", 1)
        self.step3_event("other", 1, entity="unrelated")
        self.assertEqual(self.claim(seen={1}).event_seq, 2)

    def test_fencing_owner_attempt_token(self):
        self.ingest()
        claim = self.claim()
        for change in ({"worker_id": "other"}, {"attempt_number": 2},
                       {"attempt_number": True}, {"lease_token": "0" * 32}):
            with self.subTest(field=list(change)), self.assertRaises(store.StaleLeaseError):
                self.settle(claim, **change)
        self.assertEqual(self.sql("SELECT transition FROM delivery_audit"), [("leased",)])
        self.settle(claim)
        with self.assertRaises(store.StaleLeaseError):
            self.settle(claim)

    def test_outcome_pairing(self):
        self.ingest()
        claim = self.claim()
        for outcome, status, error in (("retryable", 422, "TARGET_HTTP_5XX"),
                                       ("permanent", 429, "TARGET_HTTP_4XX"),
                                       ("delivered", 204, "extra"), ("delivered", True, ""),
                                       ("retryable", 500, "TARGET_TRANSPORT_ERROR"),
                                       ("retryable", -1, "TARGET_TRANSPORT_ERROR")):
            with self.subTest(outcome=outcome, status=status), self.assertRaises(store.StoreError):
                self.settle(claim, outcome, status, error)
        self.assertEqual(self.sql("SELECT transition FROM delivery_audit"), [("leased",)])

    def test_recovery_boundary_and_fencing(self):
        self.ingest()
        claim = self.claim()
        def recover(now):
            return store.recover_expired_leases(self.db, self.policy, "recovery", now)
        self.assertEqual(recover(41)["recovered_to_retry"], 0)
        self.assertEqual(recover(42)["recovered_to_retry"], 1)
        self.assertEqual(self.sql("SELECT last_error_code,next_attempt_at_unix FROM inbox_events"),
                         [("LEASE_EXPIRED", 44)])
        self.assertEqual(self.sql("SELECT worker_id,lease_token,lease_expires_at_unix FROM delivery_audit "
                                  "WHERE transition='lease_recovered'"), [("recovery", claim.lease_token, 0)])
        self.assertIsNone(self.claim(43))
        next_claim = self.claim(44)
        self.assertNotEqual(next_claim.lease_token, claim.lease_token)
        with self.assertRaises(store.StaleLeaseError):
            self.settle(claim, now=44)
        self.assertEqual(self.settle(next_claim, now=44)["state_after"], "delivered")

    def test_last_expired_attempt_dead_letters(self):
        self.policy = replace(self.policy, delivery=replace(self.policy.delivery, max_attempts=1))
        self.ingest()
        claim = self.claim()
        result = store.recover_expired_leases(self.db, self.policy, "recovery", claim.lease_expires_at_unix)
        self.assertEqual((result["dead_lettered"], result["recovered_to_retry"]), (1, 0))
        item = store.inspect_dlq(self.db, claim.event_seq)
        self.assertEqual((item["terminal_reason_code"], item["last_error_code"]),
                         ("MAX_ATTEMPTS_EXHAUSTED", "LEASE_EXPIRED_MAX_ATTEMPTS"))

    def test_dlq_list_and_inspect_readonly(self):
        for i in range(3):
            self.step3_event(str(i), 1, entity=str(i))
            self.settle(self.claim(), "permanent", 404, "TARGET_HTTP_4XX")
        self.db.chmod(0o400)
        listing = store.list_dlq(self.db, self.policy, "orders", limit=2)
        self.assertEqual((listing["total_dlq_events"], listing["truncated"]), (3, True))
        self.assertEqual([item["event_seq"] for item in listing["items"]], [1, 2])
        self.assertEqual(set(listing["items"][0]), {
            "attempt_count", "dead_lettered_at_unix", "entity_id", "entity_type", "event_seq", "event_type",
            "idempotency_key", "last_error_code", "last_http_status", "replay_generation", "source_id",
            "source_sequence", "terminal_reason_code",
        })
        self.assertEqual(store.list_dlq(self.db, source_id="other")["items"], [])
        with self.assertRaises(store.StoreError):
            store.list_dlq(self.db, self.policy, source_id="other")
        item = store.inspect_dlq(self.db, 1, self.policy)
        self.assertEqual(item["data"], self.event["data"])
        self.assertEqual([row["transition"] for row in item["delivery_history"]], ["leased", "dead_lettered"])
        for limit in (0, 501, True):
            with self.assertRaises(store.StoreError):
                store.list_dlq(self.db, limit=limit)

    def test_repeated_dlq_replay_generation(self):
        seq = self.step3_event("first", 1)
        for generation in (1, 2):
            claim = self.claim(now=15)
            self.assertEqual(claim.attempt_number, 1)
            self.settle(claim, "permanent", 422, "TARGET_HTTP_4XX", now=15)
            self.assertEqual(store.inspect_dlq(self.db, seq)["replay_generation"], generation)
            replay = store.replay_dlq(self.db, self.policy, seq, "replay", 15)
            self.assertEqual(replay["dlq_count"], generation)
            self.assertEqual(self.sql("SELECT delivery_state,attempt_count,next_attempt_at_unix,dlq_count,"
                                      "last_error_code,last_http_status FROM inbox_events"),
                             [("pending", 0, 15, generation, "", 0)])
            with self.assertRaises(store.StoreError):
                store.replay_dlq(self.db, self.policy, seq, "replay", 15)
        self.settle(self.claim(now=15), now=15)
        self.assertEqual(store.list_dlq(self.db)["total_dlq_events"], 0)

    def test_invalid_worker_and_time_overflow(self):
        self.ingest()
        for now, worker in ((2**63-2, "valid"), (2**63-32, "valid"), (12, "!")):
            with self.assertRaises(store.StoreError):
                self.claim(now, worker)
        self.assertEqual(self.sql("SELECT delivery_state FROM inbox_events"), [("pending",)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM delivery_audit"), [(0,)])


class VersionFloorTests(unittest.TestCase):
    def test_sqlite_version_floor(self):
        source = SourceSpec("orders", 60, frozenset({"changed"}), frozenset({"order"}))
        policy = Policy("bridge", 4096, {"orders": source}, "0" * 64)
        for version, expected_error in (
            ((3, 36, 9), "SQLite 3.37.0 or newer required"),
            ((3, 37, 0), None),
            ((3, 45, 1), None),
        ):
            with (
                tempfile.TemporaryDirectory(dir="/tmp") as tmp,
                patch.object(sqlite3, "sqlite_version_info", version),
            ):
                db = Path(tmp) / "inbox"
                try:
                    store.init_db(db, policy, 2)
                    store.verify_ledger(db, policy)
                except store.StoreError as exc:
                    error = str(exc)
                else:
                    error = None
            self.assertEqual(error, expected_error, f"reported SQLite version {version}")
