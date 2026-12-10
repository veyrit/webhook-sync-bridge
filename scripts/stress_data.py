"""Seeded arrivals and independent reference results. No bridge runtime imports."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import random


SEED = 20261210
NOW = 1000
POLL = "orders_poll"
SOURCES = ("billing_push", "orders_push", POLL)
SPECIAL = ("crash", "limited", "temporary", "exhaust", "poison", "repair")


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def namespace(source):
    return "billing" if source == "billing_push" else "orders"


def event(key, entity, seq, cents):
    return {"idempotency_key": key, "entity_id": entity, "source_sequence": seq,
            "event_type": "updated", "entity_type": "account", "occurred_at_unix": NOW - 5,
            "data": {"cents": cents}}


@dataclass(frozen=True)
class Push:
    source: str
    item: dict
    key: str = "current"
    fault: str = ""
    pretty: bool = False

    def body(self):
        if self.fault == "malformed":
            return b'{"data":'
        if self.pretty:
            return json.dumps(self.item, indent=2).encode("ascii")
        return wire(self.item)


@dataclass
class Workload:
    pushes: list
    pages: list

    def page(self, index):
        return wire({"events": self.pages[index], "has_more": index + 1 < len(self.pages),
                     "next_cursor": f"page:{index + 1}"})

    @property
    def operations(self):
        return len(self.pushes) + sum(map(len, self.pages)) + 1  # rejected page attempt


def workload(size=5000):
    """Shuffle two interleaved order feeds and an unrelated billing feed."""
    if size < 24:
        raise ValueError("at least 24 generated updates required")
    rng = random.Random(SEED)
    pushes = [Push("billing_push", event(key, key, 1, 0)) for key in SPECIAL]
    bridge = event("cross-ingress", "shared", 10, 17)
    pushes.append(Push(POLL, bridge, "previous"))
    pushes.append(Push("orders_push", event("shared-new", "shared", 20, 10)))
    first = pushes[0]
    pushes.extend([
        Push(first.source, first.item, pretty=True),
        Push(first.source, dict(first.item, data={"cents": 999})),
        Push(first.source, first.item, fault="invalid"),
        Push(first.source, first.item, fault="skew"),
        Push(first.source, first.item, fault="malformed"),
        Push(first.source, dict(first.item, event_type="other"), fault="disallowed"),
    ])
    pulls = [bridge, event("shared-stale", "shared", 19, 11)]
    updates = list(range(size))
    rng.shuffle(updates)
    for index in updates:
        item = event(f"update:{index}", f"account:{index % 64}", index + 1, rng.randrange(1_000_000))
        channel = rng.randrange(8)
        if channel < 2:
            pushes.append(Push(SOURCES[channel], item, "current" if index % 3 else "previous"))
        else:
            pulls.append(item)
    # Even small integration fixtures go through truncation, denial, and resume.
    batch = min(250, max(1, len(pulls) // 5))
    return Workload(pushes, [pulls[i:i + batch] for i in range(0, len(pulls), batch)])


class Reference:
    """Apply the published admission and checkpoint contract to submitted events."""

    def __init__(self):
        self.audit = []
        self.rows = []
        self.identities = {}
        self.watermarks = {}
        self.checkpoint = []
        self.head = "0" * 64

    def record(self, source, key, kid, decision, reason, raw_digest, semantic=""):
        fields = [len(self.audit) + 1, NOW, source, key, kid, decision, reason, raw_digest, semantic, self.head]
        parts = [b"webhook-bridge:v1:audit"] + [str(value).encode("ascii") for value in fields]
        self.head = digest(b"".join(len(part).to_bytes(4, "big") + part for part in parts))
        self.audit.append(fields + [self.head])

    def admit(self, source, kid, ingress, item, raw_digest):
        key = item["idempotency_key"]
        semantic = digest(wire(dict(item, source_id=source)))
        prior = self.identities.get((source, key))
        if prior is not None:
            if prior["payload_sha256"] == semantic:
                prior["duplicate_count"] += 1
                decision, reason = "duplicate_ignored", "DUPLICATE_IDEMPOTENT_REPLAY"
            else:
                decision, reason = "conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"
        else:
            entity = (namespace(source), item["entity_type"], item["entity_id"])
            seq = len(self.rows) + 1
            advance = item["source_sequence"] > self.watermarks.get(entity, (0,))[0]
            if advance:
                self.watermarks[entity] = (item["source_sequence"], seq, NOW)
            row = dict(item, source_id=source, ingress_kind=ingress, ordering_namespace=namespace(source),
                       event_seq=seq, payload_sha256=semantic, duplicate_count=0,
                       delivery_state="pending" if advance else "superseded")
            self.identities[source, key] = row
            self.rows.append(row)
            decision = "admitted"
            reason = "ACCEPTED" if advance else "SUPERSEDED_BY_NEWER_SEQUENCE"
        self.record(source, key, kid, decision, reason, raw_digest, semantic)

    def ingest(self, stream):
        faults = {"invalid": ("auth_denied", "SIGNATURE_INVALID"),
                  "skew": ("auth_denied", "TIMESTAMP_OUT_OF_SKEW"),
                  "malformed": ("schema_denied", "INVALID_JSON_SYNTAX_OR_DEPTH"),
                  "disallowed": ("schema_denied", "UNSUPPORTED_EVENT_OR_ENTITY_TYPE")}
        for request in stream.pushes:
            raw_digest = digest(request.body())
            if request.fault:
                self.record(request.source, "", request.key, *faults[request.fault], raw_digest)
            else:
                self.admit(request.source, request.key, "webhook", request.item, raw_digest)
        count = 0
        for index, items in enumerate(stream.pages):
            raw_digest = digest(stream.page(index))
            if index == 1:
                self.record(POLL, "", "current", "auth_denied", "SIGNATURE_INVALID", raw_digest)
            for item in items:
                self.admit(POLL, "current", "poll", item, raw_digest)
            count += len(items)
            self.checkpoint = [[POLL, f"page:{index + 1}", index + 1, count, NOW, len(self.audit)]]
        return self

    def expected(self):
        """Explicit attempt schedule for this fixture, including replays after repair."""
        posted, applied = [], []
        envelopes = {}
        for row in self.rows:
            if row["delivery_state"] == "superseded":
                continue
            seq = row["event_seq"]
            env = {k: v for k, v in row.items() if k not in {"duplicate_count", "delivery_state"}}
            envelopes[seq] = dict(env, bridge_id="stress")
            posted.append([seq, 1])
            if row["idempotency_key"] not in SPECIAL[1:]:
                applied.append(envelopes[seq])
        # The first POST has taken effect when the worker crashes. Crash recovery,
        # throttling, temporary failure, and exhaustion all cause a second attempt.
        by_key = {row["idempotency_key"]: row for row in self.rows[:len(SPECIAL)]}
        for key in SPECIAL[:4]:
            seq = by_key[key]["event_seq"]
            posted.append([seq, 2])
            if key in ("limited", "temporary"):
                applied.append(envelopes[seq])
        for key in ("exhaust", "repair"):
            seq = by_key[key]["event_seq"]
            posted.append([seq, 1])
            applied.append(envelopes[seq])
        poison = by_key["poison"]
        dlq = [{field: poison[field] for field in
                ("entity_id", "entity_type", "event_seq", "event_type", "idempotency_key", "source_id", "source_sequence")}]
        dlq[0].update(attempt_count=1, dead_lettered_at_unix=NOW + 10, last_error_code="TARGET_HTTP_4XX",
                      last_http_status=422, replay_generation=1, terminal_reason_code="PERMANENT_TARGET_REJECTION")
        rows = []
        for row in self.rows:
            state = row["delivery_state"]
            if state == "pending":
                state = "dead_lettered" if row is poison else "delivered"
            rows.append(dict(row, delivery_state=state))
        states = dict.fromkeys(("pending", "in_flight", "retry_scheduled", "delivered",
                                "dead_lettered", "superseded"), 0)
        states.update(Counter(row["delivery_state"] for row in rows))
        decisions = dict(Counter(entry[5] for entry in self.audit))
        ledger = {"audit_records": len(self.audit), "bridge_id": "stress", "decisions": decisions,
                  "duplicate_replays": decisions["duplicate_ignored"], "head_chain_sha256": self.head,
                  "inbox_events": len(rows), "pending_events": states["pending"], "schema_version": 1,
                  "source_cursors": {POLL: self.checkpoint[0][1]}, "superseded_events": states["superseded"],
                  "tracked_entities": len(self.watermarks), "delivery_audit_records": 2 * len(posted) + 2,
                  "delivery_states": states, "dlq_events": len(dlq)}
        return {"audit": self.audit, "head": self.head, "inbox": rows, "checkpoints": self.checkpoint, "ledger": ledger,
                "watermarks": [list(k + v) for k, v in sorted(self.watermarks.items())],
                "dlq": dlq, "posts": posted, "effects": applied}
