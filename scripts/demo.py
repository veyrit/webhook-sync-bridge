"""Run the synthetic push/poll, delivery-failure and operator-recovery case study."""

import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.loopback import private_ring, serve, signed_pages
from webhook_bridge import auth, delivery, poll, store
from webhook_bridge.policy import canonical, load_policy

BILLING, ORDERS, POLLER = "billing_webhooks", "orders_webhooks", "orders_poll"
NOW = 1000


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def event(key, entity, sequence, cents):
    return {"idempotency_key": key, "entity_id": entity, "entity_type": "record",
            "event_type": "record.updated", "source_sequence": sequence,
            "occurred_at_unix": NOW, "data": {"cents": cents}}


def receive_events(db, policy, ring):
    billing = event("invoice:retry", "invoice-1", 1, 999)
    order = event("order:crash", "order-2", 9, 2000)
    late = event("order:older", "order-2", 6, 1700)
    poison = event("order:poison", "order-3", 1, 3100)
    next_order = event("order:next", "order-2", 10, 2100)
    incoming = []

    def note(source, item, variation):
        incoming.append({"source_id": source, "idempotency_key": item["idempotency_key"],
                         "entity_id": item["entity_id"], "source_sequence": item["source_sequence"],
                         "variation": variation})

    def push(source, item, variation, reason, key_id="current"):
        note(source, item, variation)
        raw = (json.dumps(item, indent=2) if variation == "reserialized" else canonical(item)).encode()
        # An outstanding delivery was signed while the previous key was active.
        signing_key = auth.KeyEntry("active", ring[source][key_id].secret_bytes)
        header = auth.sign_webhook({source: {key_id: signing_key}}, source, key_id, NOW, raw)
        if variation == "invalid-signature":
            header = header[:-1] + ("1" if header[-1] == "0" else "0")
        receipt = store.ingest_webhook(db, policy, ring, source, header, raw, NOW)
        check(receipt["reason_code"] == reason, "unexpected webhook decision")

    push(BILLING, billing, "retiring-key", "ACCEPTED", key_id="previous")
    push(BILLING, billing, "reserialized", "DUPLICATE_IDEMPOTENT_REPLAY")
    push(BILLING, dict(billing, data={"cents": 1000}), "changed-amount", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
    push(ORDERS, order, "active-key", "ACCEPTED")
    push(ORDERS, order, "invalid-signature", "SIGNATURE_INVALID")
    pages = {None: {"events": [late], "has_more": True, "next_cursor": "page:1"},
             "page:1": {"events": [poison, next_order], "has_more": False, "next_cursor": "page:2"}}
    for item in (late, poison, next_order):
        note(POLLER, item, "signed-page")
    with serve(get=signed_pages(pages, ring, POLLER, NOW)) as base:
        result = poll.poll_sync(db, policy, ring, POLLER, base + "/feed", NOW)
    check(result["status"] == "ok" and result["admitted_superseded"] == 1
          and result["admitted_pending"] == 2 and result["pages_committed"] == 2,
          "poll checkpoint or shared ordering failed")
    return {"scenario": "Before bridge governance", "source_events": dict(Counter(
        item["source_id"] for item in incoming)), "incoming_events": incoming,
        "duplicate_replay": 1, "mutated_conflict": 1, "stale_sequence": late["source_sequence"],
        "transient_http_status": 503, "crash_window": "after target effect and before SQLite settlement",
        "poison_http_status": 422}


def deliver_and_recover(db, policy, policy_path):
    attempts = []
    effects = []
    processed = set()
    repaired = False

    def target(path, headers, body):
        obj = json.loads(body)
        key = headers["Idempotency-Key"]
        expected = f"{policy.bridge_id}:{obj['event_seq']}:{obj['payload_sha256']}"
        check(path == "/target" and key == expected, "unexpected delivery request")
        attempts.append((obj["idempotency_key"], key))
        if obj["idempotency_key"] == "invoice:retry" and headers["X-Bridge-Attempt"] == "1":
            return 503, {}, b""
        if obj["idempotency_key"] == "order:poison" and not repaired:
            return 422, {}, b""
        if key not in processed:
            processed.add(key)
            effects.append(obj)
        return 200, {}, b""

    class SimulatedCrash(Exception):
        pass

    with serve(post=target) as base:
        def batch(now, limit=None):
            return delivery.deliver_batch(db, policy, base + "/target", "demo-worker", now, limit)

        check(batch(NOW, 1)["retry_scheduled"] == 1, "transient response did not schedule a retry")
        try:
            with patch.object(store, "settle_delivery", side_effect=SimulatedCrash):
                batch(NOW, 1)
        except SimulatedCrash:
            pass
        else:
            raise RuntimeError("worker crash injection was missed")
        check([e["idempotency_key"] for e in effects] == ["order:crash"], "crash window missing target effect")
        check(batch(NOW)["dead_lettered"] == 1, "poison event did not enter DLQ")
        listing = store.list_dlq(db, policy)
        check(listing["total_dlq_events"] == 1, "missing DLQ record")
        seq = listing["items"][0]["event_seq"]
        inspected = store.inspect_dlq(db, seq, policy)
        check(inspected["last_http_status"] == 422 and inspected["terminal_reason_code"] ==
              "PERMANENT_TARGET_REJECTION" and inspected["data"] == {"cents": 3100},
              "incorrect DLQ inspection")
        expiry = NOW + policy.delivery.lease_seconds
        recovered = store.recover_expired_leases(db, policy, "demo-recovery", expiry)
        check(recovered["recovered_to_retry"] == 1, "lost crash recovery")
        repaired = True
        replay = store.replay_dlq(db, policy, seq, "demo-operator", expiry)
        check(replay["state_after"] == "pending", "failed DLQ replay")
        check(batch(expiry + policy.delivery.backoff_seconds(1))["delivered"] == 4, "incomplete delivery")

    crash_keys = [key for event_key, key in attempts if event_key == "order:crash"]
    check(len(crash_keys) == 2 and len(set(crash_keys)) == 1, "idempotency key changed on recovery")
    check(all(name != "order:older" for name, _ in attempts), "superseded event reached the target")
    latest = {}
    regressions = 0
    for obj in effects:
        identity = obj["ordering_namespace"], obj["entity_type"], obj["entity_id"]
        regressions += obj["source_sequence"] <= latest.get(identity, 0)
        latest[identity] = obj["source_sequence"]
    verified = subprocess.run(
        [sys.executable, "-E", "-s", "-B", "-m", "webhook_bridge", "verify-ledger",
         "--db", str(db), "--policy", str(policy_path)], cwd=ROOT, capture_output=True, text=True, check=True,
    )
    ledger = json.loads(verified.stdout)
    check(ledger == store.verify_ledger(db), "ledger verification differs without policy")
    delivery_head = ledger.pop("delivery_head_chain_sha256")
    check(len(delivery_head) == hashlib.sha256().digest_size * 2, "delivery audit head missing")
    duplicates = len(effects) - len({e["event_seq"] for e in effects})
    check(regressions == duplicates == 0 and len(effects) == ledger["delivery_states"]["delivered"] == 4
          and ledger["inbox_events"] == sum(ledger["delivery_states"].values()) == 5,
          "target or inbox conservation failed")
    return dict(ledger, scenario="After bridge reconciliation", target_effects=len(effects),
                target_attempts=len(attempts), target_double_writes=duplicates,
                causal_order_regressions=regressions, recovered_leases=recovered["recovered_to_retry"],
                replayed_dlq_events=1)


def run_demo():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bridge-demo-") as directory:
        work = Path(directory)
        policy_path = ROOT / "examples/bridge.policy.json"
        policy = load_policy(policy_path)
        ring = private_ring(work, policy.sources)
        db = work / "bridge"
        store.init_db(db, policy, NOW)
        before = receive_events(db, policy, ring)
        after = deliver_and_recover(db, policy, policy_path)
        return before, after


if __name__ == "__main__":
    before, after = run_demo()
    print(canonical({"before": before, "after": after}))
