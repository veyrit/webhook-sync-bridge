import contextlib
import io
import json
import os
import sqlite3
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from webhook_bridge import cli


class CliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.policy = self.work / "policy"
        self.secret = self.work / "ring"
        self.body = self.work / "body"
        self.db = self.work / "inbox"
        self.spec = {"format_version": 1, "bridge_id": "cli", "max_body_bytes": 1024,
                     "sources": [{"source_id": "billing", "max_skew_seconds": 30,
                                  "allowed_event_types": ["created"], "allowed_entity_types": ["sale"]}]}
        self.event = {"idempotency_key": "sale:new", "entity_id": "one", "event_type": "created",
                      "entity_type": "sale", "occurred_at_unix": 100, "source_sequence": 1,
                      "data": {"cents": 122}}
        ring = {"format_version": 1, "sources": {"billing": [{
            "key_id": "primary", "status": "active", "secret_hex": os.urandom(32).hex(),
        }]}}
        self.secret.touch(mode=0o600)
        self.secret.write_text(json.dumps(ring))
        self.policy.write_text(json.dumps(self.spec))
        self.body.write_text(json.dumps(self.event))

    def invoke(self, *args, rc=0):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                result = cli.main([str(arg) for arg in args])
            except SystemExit as exc:
                result = exc.code
        self.assertEqual(result, rc, stderr.getvalue())
        if rc == 2:
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertNotIn("Traceback", stderr.getvalue())
            return
        self.assertEqual(stderr.getvalue(), "")
        value = json.loads(stdout.getvalue())
        self.assertEqual(stdout.getvalue(), json.dumps(value, ensure_ascii=True, sort_keys=True,
                                                        separators=(",", ":")) + "\n")
        return value

    def init(self, *args, rc=0):
        return self.invoke("init-db", "--policy", self.policy, "--db", self.db, *args, rc=rc)

    def sign(self, rc=0):
        return self.invoke("sign-webhook", "--source", "billing", "--key-id", "primary",
                           "--timestamp", 100, "--secrets-file", self.secret,
                           "--payload-file", self.body, rc=rc)

    def ingest_args(self, header, source):
        return ["ingest-webhook", "--policy", self.policy, "--secrets-file", self.secret,
                "--db", self.db, "--source", source, "--signature", header,
                "--payload-file", self.body, "--now-unix", "100"]

    def ingest(self, header, rc=0, source="billing"):
        return self.invoke(*self.ingest_args(header, source), rc=rc)

    def test_umask_equivalence(self):
        results = []
        for mask in (0o002, 0o022):
            self.db = self.work / str(mask)
            previous = os.umask(mask)
            try:
                init = self.init("--now-unix", 0)
                self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
                accepted = self.ingest(self.sign()["header"])
                ledger = self.invoke("verify-ledger", "--db", self.db)
                results.append((init, accepted, ledger))
            finally:
                os.umask(previous)
        self.assertEqual(results[0], results[1])

    def test_default_init_time(self):
        with patch.object(cli.time, "time", return_value=1220.5):
            self.init()
        with contextlib.closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(connection.execute("SELECT created_at_unix FROM bridge_meta").fetchone(), (1220,))

    def test_custom_init_time_zero(self):
        self.init("--now-unix", 0)
        with contextlib.closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(connection.execute("SELECT created_at_unix FROM bridge_meta").fetchone(), (0,))

    def test_exclusive_initialization(self):
        self.init()
        self.init(rc=2)

    def test_rejection_exit_and_receipt(self):
        self.init()
        header = self.sign()["header"]
        event = self.ingest(header)
        self.assertEqual(event["decision"], "admitted")
        self.assertEqual(set(event), {"audit_seq", "chain_sha256", "decision", "event_seq",
                                      "idempotency_key", "reason_code", "source_id"})
        self.assertEqual(self.ingest(header)["decision"], "duplicate_ignored")
        self.event["data"]["cents"] += 1
        self.body.write_text(json.dumps(self.event))
        conflict = self.ingest(self.sign()["header"], 3)
        self.assertEqual(conflict["reason_code"], "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
        self.assertEqual(conflict["event_seq"], None)
        invalid = self.ingest(header, 3)
        self.assertEqual((invalid["reason_code"], invalid["idempotency_key"]), ("SIGNATURE_INVALID", ""))

    def test_unknown_source(self):
        self.init()
        denied = self.ingest("invalid", 3, source="other")
        self.assertEqual((denied["reason_code"], denied["source_id"]), ("UNKNOWN_SOURCE", "other"))

    def test_schema_denial(self):
        self.init()
        self.body.write_bytes(b"\xff")
        denied = self.ingest(self.sign()["header"], 3)
        self.assertEqual((denied["reason_code"], denied["decision"]),
                         ("INVALID_UTF8_OR_FRAMING", "schema_denied"))

    def test_malformed_policy(self):
        self.policy.write_text("{}")
        self.init(rc=2)
        self.assertFalse(self.db.exists())

    def test_all_sources_require_keys_before_open(self):
        self.spec["sources"].append(dict(self.spec["sources"][0], source_id="spare"))
        self.policy.write_text(json.dumps(self.spec))
        with patch.object(cli.store, "ingest_webhook", side_effect=AssertionError("DB reached")):
            self.ingest(self.sign()["header"], 2)

    def test_oversize_before_open(self):
        self.body.write_bytes(bytes(self.spec["max_body_bytes"] + 1))
        with patch.object(cli.store, "ingest_webhook", side_effect=AssertionError("DB reached")):
            self.ingest("broken", 2)

    def test_linked_payload_before_open(self):
        link = self.work / "link"
        link.symlink_to(self.body)
        self.body = link
        with patch.object(cli.store, "ingest_webhook", side_effect=AssertionError("DB reached")):
            self.ingest("broken", 2)

    def test_sign_body_limit(self):
        self.body.write_bytes(bytes(1_048_577))
        self.sign(rc=2)

    def test_invalid_policy_abbreviation(self):
        self.invoke("validate-policy", "--pol", self.policy, rc=2)

    def test_invalid_timestamp(self):
        self.init("--now-unix", 2**63, rc=2)
        self.init("--now-unix", -1, rc=2)
        self.init("--now-unix", "1.0", rc=2)
        self.assertFalse(self.db.exists())

    def test_ledger_wrong_bridge(self):
        self.init()
        self.spec.update(bridge_id="different")
        self.policy.write_text(json.dumps(self.spec))
        self.invoke("verify-ledger", "--db", self.db, "--policy", self.policy, rc=2)

    def poll(self, endpoint="http://127.0.0.1:1/events", rc=0, source="billing"):
        return self.invoke("poll-sync", "--policy", self.policy, "--db", self.db,
                           "--secrets-file", self.secret, "--source", source,
                           "--endpoint-url", endpoint, "--now-unix", 100, rc=rc)

    def enable_poll(self):
        self.spec["sources"][0]["poll"] = {
            "max_page_bytes": 4096, "max_events_per_page": 2, "max_pages_per_run": 2,
            "timeout_ms": 1000,
        }
        self.policy.write_text(json.dumps(self.spec))
        self.init()

    def test_poll_disabled(self):
        self.init()
        with patch.object(cli.poll, "fetch_page", side_effect=AssertionError("network reached")):
            self.poll(rc=2)
        self.assertEqual(self.invoke("verify-ledger", "--db", self.db)["audit_records"], 0)

    def test_poll_unknown_source(self):
        self.enable_poll()
        with patch.object(cli.poll, "fetch_page", side_effect=AssertionError("network reached")):
            self.poll(rc=2, source="absent")
        self.assertEqual(self.invoke("verify-ledger", "--db", self.db)["source_cursors"], {})

    def test_poll_invalid_endpoint(self):
        self.enable_poll()
        self.poll("http://localhost:1/events", rc=2)
        self.assertEqual(self.invoke("verify-ledger", "--db", self.db)["audit_records"], 0)

    def test_poll_denial_exit(self):
        self.enable_poll()
        with patch.object(cli.poll, "fetch_page", return_value=(b"invalid", "")):
            denied = self.poll(rc=3)
        self.assertEqual(denied["reason_code"], "MALFORMED_SIGNATURE_HEADER")
        self.assertEqual(denied["status"], "denied")
        self.assertEqual(denied["pages_committed"], 0)
        self.assertIsNone(denied["cursor_after"])
        ledger = self.invoke("verify-ledger", "--db", self.db)
        self.assertEqual(ledger["audit_records"], 1)
        self.assertEqual(denied["head_chain_sha256"], ledger["head_chain_sha256"])

    def test_poll_transport_error(self):
        self.enable_poll()
        with patch.object(cli.poll, "fetch_page", side_effect=cli.poll.PollTransportError("timeout")):
            self.poll(rc=2)
        self.assertEqual(self.invoke("verify-ledger", "--db", self.db)["audit_records"], 0)

    def test_poll_requires_full_coverage(self):
        self.enable_poll()
        self.spec["sources"].append(dict(self.spec["sources"][0], source_id="other"))
        self.policy.write_text(json.dumps(self.spec))
        with patch.object(cli.poll, "fetch_page", side_effect=AssertionError("network reached")):
            self.poll(rc=2)

    def batch(self, *extra, rc=0):
        return self.invoke("deliver-batch", "--db", self.db, "--policy", self.policy,
                           "--target-url", "http://127.0.0.1:1/items", "--worker-id", "sender",
                           "--now-unix", 115, *extra, rc=rc)

    def test_empty_delivery_commands(self):
        self.init()
        result = self.batch()
        self.assertEqual(result, {"attempted": 0, "dead_lettered": 0, "delivered": 0,
                                  "delivery_head_chain_sha256": "0" * 64, "retry_scheduled": 0,
                                  "stale_leases_lost": 0, "worker_id": "sender"})
        self.assertEqual(self.invoke("dlq-list", "--db", self.db),
                         {"items": [], "total_dlq_events": 0, "truncated": False})
        recovered = self.invoke("recover-leases", "--db", self.db, "--policy", self.policy,
                                "--worker-id", "recovery", "--now-unix", 115)
        self.assertEqual(recovered["recovered_to_retry"], 0)
        self.assertEqual(recovered["delivery_head_chain_sha256"], result["delivery_head_chain_sha256"])

    def test_delivery_rejection_exits(self):
        result = {"attempted": 1, "dead_lettered": 0, "delivered": 0, "retry_scheduled": 0,
                  "stale_leases_lost": 0, "worker_id": "sender", "delivery_head_chain_sha256": "0" * 64}
        for failure in ("dead_lettered", "retry_scheduled", "stale_leases_lost"):
            with self.subTest(failure=failure), patch.object(
                    cli.delivery, "deliver_batch", return_value=dict(result, **{failure: 1})):
                self.assertEqual(self.batch(rc=3)[failure], 1)

    def test_delivery_invalid_options_leave_inbox_untouched(self):
        self.init()
        self.ingest(self.sign()["header"])
        for arguments in (("--max-events", "0"), ("--max-events", "51"), ("--worker-id", "Bad"),
                          ("--target-url", "https://127.0.0.1:1/items"), ("--now-unix", "-1")):
            with self.subTest(arguments=arguments):
                self.batch(*arguments, rc=2)
        ledger = self.invoke("verify-ledger", "--db", self.db)
        self.assertEqual((ledger["pending_events"], ledger["delivery_audit_records"]), (1, 0))

    def test_dlq_invalid_commands(self):
        self.init()
        self.invoke("dlq-list", "--db", self.db, "--limit", 501, rc=2)
        self.invoke("dlq-list", "--db", self.db, "--policy", self.policy, "--source", "absent", rc=2)
        self.invoke("dlq-inspect", "--db", self.db, "--event-seq", 1, rc=2)
        self.invoke("dlq-replay", "--db", self.db, "--policy", self.policy, "--event-seq", 1,
                    "--worker-id", "operator", "--now-unix", 100, rc=2)
        self.invoke("dlq-inspect", "--db", self.db, "--event-seq", 2**63, rc=2)

    def test_parallel_process_retries(self):
        self.init()
        header = self.sign()["header"]
        source = Path(cli.__file__).resolve().parents[1]
        launch = [sys.executable, "-I", "-B", "-c",
                  "import sys; sys.path.insert(0,sys.argv.pop(1)); "
                  "from webhook_bridge.cli import main; sys.exit(main())", str(source)]
        args = launch + [str(arg) for arg in self.ingest_args(header, "billing")]

        def retry(_):
            result = subprocess.run(args, cwd=self.work, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        with ThreadPoolExecutor(max_workers=4) as pool:
            receipts = list(pool.map(retry, range(6)))
        self.assertEqual(sorted(row["audit_seq"] for row in receipts), list(range(1, 7)))
        ledger = self.invoke("verify-ledger", "--db", self.db)
        self.assertEqual((ledger["inbox_events"], ledger["duplicate_replays"]), (1, 5))
