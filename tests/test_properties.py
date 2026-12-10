"""Two hundred seeded, independent histories compared with a small in-memory model."""

import json
import os
import random
import sqlite3
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from webhook_bridge import auth, store
from webhook_bridge.policy import DeliverySpec, Policy, PollSpec, SourceSpec, canonical


@dataclass
class Row:
    source: str
    event: dict
    state: str
    duplicates: int = 0
    attempt: int = 0
    due: int = 0
    expiry: int = 0


class History:
    """Own the expected state and check public receipts after each randomized operation."""

    def __init__(self, case, db, policy, ring, rng, covered):
        self.case = case
        self.db = db
        self.policy = policy
        self.ring = ring
        self.rng = rng
        self.covered = covered
        self.rows = {}
        self.watermarks = {}
        self.cursors = {}
        self.decisions = Counter()
        self.now = 20
        self.delivery_records = 0

    def admit(self, step):
        replay = bool(self.rows) and self.rng.randrange(4) == 0
        previous = self.rng.choice(list(self.rows.values())) if replay else None
        if previous:
            source = previous.source
            event = previous.event.copy()
            if self.rng.randrange(2):
                event["data"] = {"alteration": step}
        else:
            source = self.rng.choice(["push", "pull"])
            event = {"idempotency_key": f"change:{step}", "event_type": "update", "entity_type": "order",
                     "entity_id": self.rng.choice(["a", "b", "c"]), "source_sequence": self.rng.randint(1, 6),
                     "occurred_at_unix": self.now, "data": {"n": step}}
        if previous is None:
            decision = "admitted"
            entity = event["entity_id"]
            advances = event["source_sequence"] > self.watermarks.get(entity, 0)
            if advances:
                self.watermarks[entity] = event["source_sequence"]
            else:
                self.covered.add("stale")
            state = "pending" if advances else "superseded"
            reason = "ACCEPTED" if advances else "SUPERSEDED_BY_NEWER_SEQUENCE"
        elif previous.event == event:
            decision, reason = "duplicate_ignored", "DUPLICATE_IDEMPOTENT_REPLAY"
        else:
            decision, reason = "conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"

        if self.rng.randrange(2):
            raw = json.dumps(event, indent=self.rng.choice([None, 2])).encode()
            header = auth.sign_webhook(self.ring, source, "k", self.now, raw)
            result = store.ingest_webhook(self.db, self.policy, self.ring, source, header, raw, self.now)
            self.case.assertEqual((result["decision"], result["reason_code"]), (decision, reason))
            self.covered.add("push")
        else:
            cursor = self.cursors.get(source)
            next_cursor = f"p:{step}"
            raw = canonical({"events": [event], "has_more": False, "next_cursor": next_cursor}).encode()
            header = auth.sign_poll_response(self.ring, source, "k", self.now, cursor, raw)
            result = store.apply_poll_page(self.db, self.policy, self.ring, source, cursor, {cursor},
                                           raw, header, self.now)
            if decision == "conflict_rejected":
                self.case.assertEqual((result["status"], result["reason_code"], result["cursor_after"]),
                                      ("denied", reason, cursor))
            else:
                counter = "admitted_" + state if previous is None else "duplicates_ignored"
                self.case.assertEqual((result["status"], result[counter], result["cursor_after"]),
                                      ("ok", 1, next_cursor))
                self.cursors[source] = next_cursor
            self.covered.add("poll")
        self.decisions[decision] += 1
        self.covered.add(decision)
        if previous is None:
            self.rows[len(self.rows) + 1] = Row(source, event, state)
        elif decision == "duplicate_ignored":
            previous.duplicates += 1

    def attempt(self):
        # A still-outstanding predecessor blocks only this entity. Iterate in
        # insertion order and remember blocked entities independently of SQLite.
        blocked = set()
        expected_seq = None
        for seq, row in self.rows.items():
            if row.state in ("superseded", "delivered"):
                continue
            entity = row.event["entity_id"]
            if entity not in blocked and row.state in ("pending", "retry_scheduled") and row.due <= self.now:
                expected_seq = seq
                break
            blocked.add(entity)
        claim = store.claim_next_delivery(self.db, self.policy, "worker", self.now)
        self.case.assertEqual(claim.event_seq if claim else None, expected_seq)
        if claim is None:
            return
        row = self.rows[expected_seq]
        row.attempt += 1
        self.case.assertEqual(claim.attempt_number, row.attempt)
        self.delivery_records += 1
        outcome = self.rng.choice(["delivered", "retryable", "permanent", "crash"])
        self.covered.add(outcome)
        if outcome == "crash":
            row.state = "in_flight"
            row.expiry = self.now + 2
            return
        status, error = {"delivered": (204, ""), "retryable": (503, "TARGET_HTTP_5XX"),
                         "permanent": (422, "TARGET_HTTP_4XX")}[outcome]
        result = store.settle_delivery(self.db, self.policy, expected_seq, "worker", claim.lease_token,
                                       row.attempt, self.now, outcome, status, error)
        if outcome == "delivered":
            row.state = "delivered"
        elif outcome == "permanent" or row.attempt == 2:
            row.state = "dead_lettered"
        else:
            row.state = "retry_scheduled"
            row.due = self.now + 1
        self.case.assertEqual(result["state_after"], row.state)
        self.delivery_records += 1

    def recover(self):
        dead = retry = 0
        for row in self.rows.values():
            if row.state == "in_flight" and row.expiry <= self.now:
                self.covered.add("expired")
                self.delivery_records += 1
                if row.attempt == 2:
                    row.state = "dead_lettered"
                    dead += 1
                else:
                    row.state = "retry_scheduled"
                    row.due = self.now + 1
                    retry += 1
        result = store.recover_expired_leases(self.db, self.policy, "recovery", self.now)
        self.case.assertEqual((result["dead_lettered"], result["recovered_to_retry"]), (dead, retry))

    def replay(self):
        active = [seq for seq, row in self.rows.items() if row.state == "dead_lettered"]
        if active:
            seq = self.rng.choice(active)
            store.replay_dlq(self.db, self.policy, seq, "operator", self.now)
            row = self.rows[seq]
            row.state, row.attempt, row.due = "pending", 0, self.now
            self.delivery_records += 1
            self.covered.add("replayed")

    def reconcile(self):
        result = store.verify_ledger(self.db, self.policy)
        self.case.assertEqual(result, store.verify_ledger(self.db))
        states = Counter(row.state for row in self.rows.values())
        self.case.assertEqual(result["inbox_events"], len(self.rows))
        self.case.assertEqual(sum(result["delivery_states"].values()), len(self.rows))
        self.case.assertEqual(+Counter(result["delivery_states"]), states)
        self.case.assertEqual(+Counter(result["decisions"]), self.decisions)
        self.case.assertEqual(result["dlq_events"], states["dead_lettered"])
        self.case.assertEqual(result["duplicate_replays"], sum(r.duplicates for r in self.rows.values()))
        self.case.assertEqual(result["source_cursors"], self.cursors)
        self.case.assertEqual(result["delivery_audit_records"], self.delivery_records)
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as conn:
            rows = conn.execute("SELECT event_seq,delivery_state,attempt_count,duplicate_count "
                                "FROM inbox_events ORDER BY event_seq").fetchall()
            self.case.assertEqual(rows, [(seq, row.state, row.attempt, row.duplicates)
                                         for seq, row in self.rows.items()])
            marks = dict(conn.execute("SELECT entity_id,max_source_sequence FROM entity_watermarks"))
            self.case.assertEqual(marks, self.watermarks)


class PropertyTests(unittest.TestCase):
    def test_randomized_admission_and_delivery(self):
        rng = random.Random(20261210)
        sources = {name: SourceSpec(name, 20, frozenset({"update"}), frozenset({"order"}), "orders",
                                    PollSpec(4096, 20, 10, 1000)) for name in ("push", "pull")}
        policy = Policy("properties", 4096, sources, "0" * 64,
                        DeliverySpec(max_attempts=2, base_backoff_seconds=1, lease_seconds=2))
        covered = set()
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="bridge-properties-") as temp:
            root = Path(temp)
            ring = {src: {"k": auth.KeyEntry("active", os.urandom(32))} for src in sources}
            for trial in range(200):
                with self.subTest(trial=trial):
                    path = root / f"history-{trial}"
                    store.init_db(path, policy, 1)
                    history = History(self, path, policy, ring, rng, covered)
                    history.admit(0)
                    for step in range(1, 19):
                        history.now += rng.randrange(3)
                        action = rng.randrange(10)
                        if action < 4:
                            history.admit(step)
                        elif action < 8:
                            history.attempt()
                        elif action == 8:
                            history.recover()
                        else:
                            history.replay()
                    history.reconcile()
                    path.unlink()
        self.assertEqual(covered, {"push", "poll", "admitted", "duplicate_ignored", "conflict_rejected",
                                   "stale", "delivered", "retryable", "permanent", "crash", "expired", "replayed"})
