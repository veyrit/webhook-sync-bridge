"""Run the seeded fault stream against the production store and two live HTTP peers."""

from collections import Counter
from contextlib import closing
import hmac
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import loopback, stress_data as data
from webhook_bridge import delivery, poll, store
from webhook_bridge.policy import load_policy

ORACLE_SHA256 = "abaad9289d6cb7eaba7512f8161441836cd4d8c1d6e7f8b683c15f703d9c8d9c"
OUTPUTS_SHA256 = "47657cb3734e14ddcfeca82bcf3cc4e690dcae3622b1039e14c4c41143811afc"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def fixture(work):
    sources = []
    for source in data.SOURCES:
        spec = {"source_id": source, "max_skew_seconds": 5, "ordering_namespace": data.namespace(source),
                "allowed_entity_types": ["account"], "allowed_event_types": ["updated"]}
        if source == data.POLL:
            spec["poll"] = {"max_events_per_page": 250, "max_pages_per_run": 2,
                            "max_page_bytes": 262144, "timeout_ms": 3000}
        sources.append(spec)
    document = {"bridge_id": "stress", "max_body_bytes": 4096, "format_version": 1, "sources": sources,
                "delivery": {"max_attempts": 2, "batch_limit": 500, "base_backoff_seconds": 1,
                             "max_backoff_seconds": 2, "lease_seconds": 1, "target_timeout_ms": 3000}}
    path = work / "policy"
    path.write_bytes(data.wire(document))
    policy = load_policy(path)
    ring = loopback.private_ring(work, data.SOURCES)
    db = work / "bridge"
    store.init_db(db, policy, data.NOW)
    return db, policy, ring


def sign_request(ring, request, now):
    timestamp = now - 6 if request.fault == "skew" else now
    raw = request.body()
    parts = [b"webhook-bridge:v1:sig", request.source.encode(), request.key.encode(),
             str(timestamp).encode(), raw]
    message = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    mac = hmac.digest(ring[request.source][request.key].secret_bytes, message, "sha256").hex()
    if request.fault == "invalid":
        mac = ("0" if mac[0] != "0" else "1") + mac[1:]
    return f"t={timestamp},kid={request.key},v1={mac}"


class Sink:
    def __init__(self):
        self.posts = []
        self.effects = []
        self.keys = {}
        self.fixed = False
        self.calls = Counter()

    def post(self, path, headers, raw):
        envelope = json.loads(raw)
        seq = envelope["event_seq"]
        key = headers["Idempotency-Key"]
        require(path == "/target" and raw == data.wire(envelope), "noncanonical target request")
        require(key == f"stress:{seq}:{envelope['payload_sha256']}", "target idempotency key")
        self.posts.append([seq, int(headers["X-Bridge-Attempt"])])
        self.calls[seq] += 1
        case = envelope["idempotency_key"]
        if case == "poison" or (case == "repair" and not self.fixed):
            status = 422
        elif case == "exhaust" and not self.fixed:
            status = 503
        elif case in ("limited", "temporary") and self.calls[seq] == 1:
            status = 429 if case == "limited" else 503
        else:
            status = 200
            if key in self.keys:
                require(raw == self.keys[key], "replayed key changed its envelope")
            else:
                self.keys[key] = raw
                self.effects.append(envelope)
        return status, {}, b""


def run_poll(db, policy, ring, stream):
    pages = {None if i == 0 else f"page:{i}": json.loads(stream.page(i)) for i in range(len(stream.pages))}
    upstream = loopback.signed_pages(pages, ring, data.POLL, data.NOW)
    calls = []

    def get(path, headers, raw):
        calls.append(path)
        status, response, body = upstream(path, headers, raw)
        if len(calls) == 2:
            signature = response["X-Source-Signature"]
            response["X-Source-Signature"] = signature[:-1] + ("0" if signature[-1] != "0" else "1")
        return status, response, body

    with loopback.serve(get=get) as url:
        def fetch():
            return poll.poll_sync(db, policy, ring, data.POLL, url + "/feed", data.NOW)

        denied = fetch()
        require((denied["reason_code"], denied["cursor_after"], denied["pages_committed"])
                == ("SIGNATURE_INVALID", "page:1", 1), "denied page moved the checkpoint")
        committed = 1
        while committed < len(pages):
            report = fetch()
            count = min(2, len(pages) - committed)
            require(report["cursor_before"] == f"page:{committed}" and report["status"] == "ok"
                    and report["pages_committed"] == count, "resume lost a page")
            committed += count
            require(report["truncated_by_page_limit"] == (committed < len(pages)), "truncation flag")
    require(calls[1] == calls[2], "denied request cursor not retried")


class InjectedCrash(Exception):
    """The target committed the POST; the worker stopped before local settlement."""


def dispatch(db, policy, sink):
    now = data.NOW + 10
    with loopback.serve(post=sink.post) as url:
        def drain(at):
            for _ in range(20):
                report = delivery.deliver_batch(db, policy, url + "/target", "sender", at)
                if report["attempted"] < policy.delivery.batch_limit:
                    return
            raise AssertionError("batch failed to drain")

        try:
            with patch.object(store, "settle_delivery", side_effect=InjectedCrash):
                delivery.deliver_batch(db, policy, url + "/target", "sender", now, 1)
        except InjectedCrash:
            pass
        require([e["idempotency_key"] for e in sink.effects] == ["crash"], "missing pre-settle effect")
        drain(now)
        recovered = store.recover_expired_leases(db, policy, "reaper", now + 1)
        require(recovered["recovered_to_retry"] == 1, "crash lease was not recovered")
        drain(now + 2)
        listing = store.list_dlq(db, policy)
        require(listing["total_dlq_events"] == 3 and not listing["truncated"], "unexpected DLQ totals")
        for summary in listing["items"]:
            item = store.inspect_dlq(db, summary["event_seq"], policy)
            key = item["idempotency_key"]
            expected = "MAX_ATTEMPTS_EXHAUSTED" if key == "exhaust" else "PERMANENT_TARGET_REJECTION"
            require(item["terminal_reason_code"] == expected and item["delivery_history"][-1]["transition"]
                    == "dead_lettered", "incorrect terminal history")
            if key in ("exhaust", "repair"):
                store.replay_dlq(db, policy, item["event_seq"], "operator", now + 3)
        sink.fixed = True
        drain(now + 3)


def observe(db, policy, sink):
    report = store.verify_ledger(db, policy)
    require(report == store.verify_ledger(db), "ledger verification depends on policy presence")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        def rows(sql):
            return [list(row) for row in conn.execute(sql)]
        audit = rows("SELECT * FROM admission_audit ORDER BY audit_seq")
        checkpoints = rows("SELECT * FROM source_cursors ORDER BY source_id")
        watermarks = rows("SELECT * FROM entity_watermarks ORDER BY ordering_namespace, entity_type, entity_id")
        inbox = []
        for row in conn.execute("""SELECT entity_id, entity_type, source_sequence, occurred_at_unix,
                event_type, idempotency_key, canonical_data_json, source_id, ingress_kind,
                ordering_namespace, event_seq, payload_sha256, duplicate_count, delivery_state
                FROM inbox_events ORDER BY event_seq"""):
            item = dict(row)
            item["data"] = json.loads(item.pop("canonical_data_json"))
            inbox.append(item)
    stable_ledger = {k: report[k] for k in (
        "audit_records", "bridge_id", "decisions", "duplicate_replays", "head_chain_sha256", "inbox_events",
        "pending_events", "schema_version", "source_cursors", "superseded_events", "tracked_entities",
        "delivery_audit_records", "delivery_states", "dlq_events",
    )}
    return {"ledger": stable_ledger, "audit": audit, "head": report["head_chain_sha256"], "inbox": inbox,
                    "watermarks": watermarks, "checkpoints": checkpoints, "dlq": store.list_dlq(db, policy)["items"],
                    "posts": sink.posts, "effects": sink.effects}


def check_outputs(expected, actual):
    report = actual["ledger"]
    for key in ("audit", "head", "watermarks", "checkpoints", "inbox", "dlq", "posts", "effects", "ledger"):
        require(actual[key] == expected[key], f"oracle mismatch in {key}")
    states = report["delivery_states"]
    require(report["inbox_events"] == sum(states.values()), "inbox conservation")
    require(states["delivered"] == len(actual["effects"]), "target effect count differs from deliveries")
    require(states["dead_lettered"] == len(actual["dlq"]), "DLQ conservation")
    superseded = {r["event_seq"] for r in actual["inbox"] if r["delivery_state"] == "superseded"}
    require(all(seq not in superseded for seq, _ in actual["posts"]), "superseded POST")
    last = {}
    for effect in actual["effects"]:
        entity = (effect["ordering_namespace"], effect["entity_type"], effect["entity_id"])
        require(effect["source_sequence"] > last.get(entity, 0), "target applied a causal regression")
        last[entity] = effect["source_sequence"]


def exercise(size=5000):
    stream = data.workload(size)
    model = data.Reference().ingest(stream)
    expected = model.expected()
    with tempfile.TemporaryDirectory(prefix="bridge-oracle-", dir="/tmp") as tmp:
        db, policy, ring = fixture(Path(tmp))
        for op in stream.pushes:
            store.ingest_webhook(db, policy, ring, op.source, sign_request(ring, op, data.NOW), op.body(), data.NOW)
        run_poll(db, policy, ring, stream)
        sink = Sink()
        dispatch(db, policy, sink)
        actual = observe(db, policy, sink)
        check_outputs(expected, actual)
    expected_digest = data.digest(data.wire({"events": stream.operations, "seed": data.SEED, "expected": expected}))
    return {"events": stream.operations, "oracle_sha256": expected_digest,
            "outputs_sha256": data.digest(data.wire(actual)), "states": actual["ledger"]["delivery_states"],
            "head": model.head, "posts": len(sink.posts)}


def main():
    result = exercise()
    require(result["oracle_sha256"] == ORACLE_SHA256, "reference digest changed")
    require(result["outputs_sha256"] == OUTPUTS_SHA256, "bridge output digest changed")
    print(f"STRESS PASS events={result['events']} seed={data.SEED} oracle_sha256={ORACLE_SHA256} outputs_sha256={OUTPUTS_SHA256}")


if __name__ == "__main__":
    main()
