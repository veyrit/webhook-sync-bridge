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
