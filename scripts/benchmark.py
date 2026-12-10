"""Measure four offline/local stages in separate interpreters on fresh trial stores."""

import argparse
import hashlib
import json
import os
import platform
import resource
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.loopback import private_ring, serve, signed_pages
from webhook_bridge import auth, delivery, poll, store
from webhook_bridge.policy import canonical, load_policy

STAGES = ("signed_webhook_ingestion", "signed_poll_sync", "fenced_target_delivery", "dual_chain_verification")
PUSH = "billing_webhooks"
PULL = "orders_poll"
NOW = 100


def event(index):
    return {"idempotency_key": f"change-{index}", "event_type": "record.updated",
            "entity_type": "record", "entity_id": f"record-{index % 100}",
            "source_sequence": index // 100 + 1, "occurred_at_unix": NOW,
            "data": {"cents": 1000 + index}}


def trial_stage(stage, count, work):
    policy = load_policy(ROOT / "examples/bridge.policy.json")
    ring = auth.load_secrets(work / "private/secrets.json")
    db = work / ("push" if stage == STAGES[0] else "pull")
    if stage == STAGES[0]:
        store.init_db(db, policy, NOW)
        bodies = [canonical(event(index)).encode("ascii") for index in range(count)]
        start = time.perf_counter_ns()
        for raw in bodies:
            signature = auth.sign_webhook(ring, PUSH, "current", NOW, raw)
            result = store.ingest_webhook(db, policy, ring, PUSH, signature, raw, NOW)
            if result["reason_code"] != "ACCEPTED":
                raise RuntimeError("unexpected benchmark admission")
        elapsed = time.perf_counter_ns() - start
        proof = {"audit_seq": result["audit_seq"], "chain": result["chain_sha256"]}
        if result["audit_seq"] != count:
            raise RuntimeError("webhook count mismatch")
    elif stage == STAGES[1]:
        store.init_db(db, policy, NOW)
        pages = {}
        size = policy.sources[PULL].poll.max_events_per_page
        for offset in range(0, count, size):
            end = min(offset + size, count)
            pages[str(offset) if offset else None] = {
                "events": [event(i) for i in range(offset, end)], "next_cursor": str(end),
                "has_more": end < count,
            }
        with serve(get=signed_pages(pages, ring, PULL, NOW)) as url:
            start = time.perf_counter_ns()
            admitted = 0
            while True:
                result = poll.poll_sync(db, policy, ring, PULL, url + "/feed", NOW)
                admitted += result["admitted_pending"]
                if not result["truncated_by_page_limit"]:
                    break
            elapsed = time.perf_counter_ns() - start
        if admitted != count or result["cursor_after"] != str(count):
            raise RuntimeError("poll count or cursor mismatch")
        proof = {"admitted": admitted, "cursor": result["cursor_after"], "chain": result["head_chain_sha256"]}
    elif stage == STAGES[2]:
        effects = set()
        target_hash = hashlib.sha256()

        def apply(path, headers, raw):
            obj = json.loads(raw)
            key = headers["Idempotency-Key"]
            expected = f"{policy.bridge_id}:{obj['event_seq']}:{obj['payload_sha256']}"
            if path != "/target" or key in effects or key != expected:
                raise RuntimeError("unexpected benchmark delivery")
            effects.add(key)
            target_hash.update(len(raw).to_bytes(4, "big") + raw)
            return 204, {}, b""

        with serve(post=apply) as url:
            start = time.perf_counter_ns()
            delivered = 0
            while delivered < count:
                result = delivery.deliver_batch(db, policy, url + "/target", "bench", NOW)
                if result["delivered"] == 0 or result["delivered"] != result["attempted"]:
                    raise RuntimeError("incomplete benchmark batch")
                delivered += result["delivered"]
            elapsed = time.perf_counter_ns() - start
        if delivered != count or len(effects) != count:
            raise RuntimeError("delivery count mismatch")
        proof = {"effects": len(effects), "target_sha256": target_hash.hexdigest()}
    elif stage == STAGES[3]:
        start = time.perf_counter_ns()
        proof = store.verify_ledger(db, policy)
        elapsed = time.perf_counter_ns() - start
        if (proof["inbox_events"] != count or proof["delivery_states"]["delivered"] != count
                or proof["delivery_audit_records"] != 2 * count):
            raise RuntimeError("verification counts differ")
        del proof["delivery_head_chain_sha256"]
    else:
        raise ValueError("unknown stage")
    return {"wall_ns": elapsed, "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "proof": proof}


def benchmark(events=5000, trials=3):
    if type(events) is not int or events < 1 or type(trials) is not int or trials < 1:
        raise ValueError("events and trials must be positive integers")
    samples = {stage: [] for stage in STAGES}
    output_digest = None
    for _ in range(trials):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="bridge-benchmark-") as directory:
            work = Path(directory)
            policy = load_policy(ROOT / "examples/bridge.policy.json")
            private_ring(work, policy.sources)
            proof = {}
            for stage in STAGES:
                result = subprocess.run([sys.executable, "-I", "-B", __file__, "--stage", stage,
                                         "--events", str(events)], cwd=work, capture_output=True,
                                        text=True, check=True)
                sample = json.loads(result.stdout)
                proof[stage] = sample.pop("proof")
                samples[stage].append(sample)
            digest = hashlib.sha256(canonical(proof).encode("ascii")).hexdigest()
            if output_digest is not None and digest != output_digest:
                raise RuntimeError("benchmark outputs differ between fresh-key trials")
            output_digest = digest
    stages = {}
    for stage, values in samples.items():
        median = statistics.median(v["wall_ns"] for v in values)
        stages[stage] = {"median_ms": round(median / 1e6, 3),
                         "events_per_second": round(events * 1e9 / median, 3),
                         "peak_rss_kib": max(v["peak_rss_kib"] for v in values),
                         "trial_ms": [round(v["wall_ns"] / 1e6, 3) for v in values],
                         "trial_rss_kib": [v["peak_rss_kib"] for v in values]}
    return {"python_version": platform.python_version(), "sqlite_version": sqlite3.sqlite_version,
            "platform_system": platform.system(), "platform_machine": platform.machine(),
            "trials": trials, "events_per_stage": events, "stages": stages,
            "deterministic_sha256": output_digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--events", type=int, default=5000)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--stage", choices=STAGES, help=argparse.SUPPRESS)
    args = parser.parse_args()
    result = (trial_stage(args.stage, args.events, Path.cwd()) if args.stage
              else benchmark(args.events, args.trials))
    print(canonical(result))


if __name__ == "__main__":
    main()
