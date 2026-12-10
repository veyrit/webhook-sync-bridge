"""Command-line entry points and single-line JSON receipts."""

import argparse
import hashlib
import sqlite3
import sys
import time

from . import auth, delivery, poll, store
from .policy import MAX_INT, canonical, load_policy, read_regular


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        self.exit(2, f"{self.prog}: {ascii(message)}\n")


def unix_time(text):
    value = int(text, 10)
    if not 0 <= value <= MAX_INT:
        raise argparse.ArgumentTypeError("timestamp outside signed 64-bit Unix time range")
    return value


def parser():
    root = Parser(prog="webhook-bridge")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-policy")
    init = commands.add_parser("init-db")
    sign = commands.add_parser("sign-webhook")
    ingest = commands.add_parser("ingest-webhook")
    verify = commands.add_parser("verify-ledger")
    sync = commands.add_parser("poll-sync")
    deliver = commands.add_parser("deliver-batch")
    recover = commands.add_parser("recover-leases")
    listing = commands.add_parser("dlq-list")
    inspect = commands.add_parser("dlq-inspect")
    replay = commands.add_parser("dlq-replay")
    for command in (validate, init, ingest, sync, deliver, recover, replay):
        command.add_argument("--policy", required=True)
    for command in (verify, listing, inspect):
        command.add_argument("--policy")
    for command in (init, ingest, verify, sync, deliver, recover, listing, inspect, replay):
        command.add_argument("--db", required=True)
    for command in (sign, ingest, sync):
        command.add_argument("--secrets-file", required=True)
        command.add_argument("--source", required=True)
    for command in (sign, ingest):
        command.add_argument("--payload-file", required=True)
    sync.add_argument("--endpoint-url", required=True)
    init.add_argument("--now-unix", type=unix_time)
    sign.add_argument("--key-id", required=True)
    sign.add_argument("--timestamp", type=unix_time, required=True)
    ingest.add_argument("--signature", required=True)
    deliver.add_argument("--target-url", required=True)
    deliver.add_argument("--max-events", type=int)
    listing.add_argument("--source")
    listing.add_argument("--limit", type=int, default=50)
    for command in (inspect, replay):
        command.add_argument("--event-seq", type=int, required=True)
    for command in (deliver, recover, replay):
        command.add_argument("--worker-id", required=True)
    for command in (ingest, sync, deliver, recover, replay):
        command.add_argument("--now-unix", required=True, type=unix_time)
    return root


def execute(args):
    if args.command == "sign-webhook":
        ring = auth.load_secrets(args.secrets_file)
        body = read_regular(args.payload_file, 1_048_576)
        header = auth.sign_webhook(ring, args.source, args.key_id, args.timestamp, body)
        return {"header": header, "key_id": args.key_id, "source_id": args.source,
                "timestamp": args.timestamp, "raw_body_sha256": hashlib.sha256(body).hexdigest()}, 0

    policy = load_policy(args.policy) if args.policy is not None else None
    if args.command == "deliver-batch":
        receipt = delivery.deliver_batch(args.db, policy, args.target_url, args.worker_id,
                                         args.now_unix, args.max_events)
        failed = any(receipt[key] for key in ("retry_scheduled", "dead_lettered", "stale_leases_lost"))
        return receipt, 3 if failed else 0
    if args.command == "recover-leases":
        return store.recover_expired_leases(args.db, policy, args.worker_id, args.now_unix), 0
    if args.command == "dlq-list":
        return store.list_dlq(args.db, policy, args.source, args.limit), 0
    if args.command == "dlq-inspect":
        return store.inspect_dlq(args.db, args.event_seq, policy), 0
    if args.command == "dlq-replay":
        return store.replay_dlq(args.db, policy, args.event_seq, args.worker_id, args.now_unix), 0
    if args.command == "verify-ledger":
        return store.verify_ledger(args.db, policy), 0
    if args.command == "validate-policy":
        return {"bridge_id": policy.bridge_id, "policy_sha256": policy.policy_sha256,
                "max_body_bytes": policy.max_body_bytes, "sources": len(policy.sources)}, 0
    if args.command == "init-db":
        now = int(time.time()) if args.now_unix is None else args.now_unix
        return store.init_db(args.db, policy, now), 0

    ring = auth.load_secrets(args.secrets_file)
    if args.command == "poll-sync":
        receipt = poll.poll_sync(args.db, policy, ring, args.source, args.endpoint_url, args.now_unix)
        return receipt, 0 if receipt["status"] == "ok" else 3
    auth.require_coverage(policy, ring)
    body = read_regular(args.payload_file, policy.max_body_bytes)
    receipt = store.ingest_webhook(args.db, policy, ring, args.source, args.signature,
                                   body, args.now_unix)
    return receipt, 0 if receipt["decision"] in ("admitted", "duplicate_ignored") else 3


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        receipt, result = execute(args)
    except OSError as exc:
        print(f"webhook-bridge: {exc.strerror or 'file error'}", file=sys.stderr)
        return 2
    except sqlite3.Error:
        print("webhook-bridge: database access or integrity check failed", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"webhook-bridge: {exc}", file=sys.stderr)
        return 2
    print(canonical(receipt))
    return result
