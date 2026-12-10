# Webhook sync bridge

A billing service retries a webhook after losing its acknowledgement. An orders API later returns an older version of the same order. At the other end, a target accepts an update just before the delivery worker crashes. The bridge records the duplicate, keeps the stale event out of the delivery queue and retries the uncertain POST with the same target key. SQLite keeps the history of all three decisions. [Admission](docs/CLAIMS.md#admission), [ordering](docs/CLAIMS.md#ordering), [delivery](docs/CLAIMS.md#delivery).

![Push and poll ingress through authentication and SQLite, then fenced delivery, DLQ replay and ledger verification](docs/architecture.svg)

## What happens to a change

| Situation | Durable outcome |
|---|---|
| A valid retry changes only JSON whitespace | The original inbox row gains one duplicate. A changed payload under the same source and key gets a conflict receipt. [Admission](docs/CLAIMS.md#admission) |
| Poll page two fails authentication or contains a conflict | Page one and its checkpoint survive. The denied page gets one audit row and the next run fetches it again. [Checkpointing](docs/CLAIMS.md#checkpointing) |
| Two feeds share an entity and sequence domain | The watermark accepts strictly newer sequences for delivery. Equal or older arrivals stay inspectable as superseded. [Ordering](docs/CLAIMS.md#ordering) |
| A target throttles, rejects or loses a delivery | Retryable failures back off. A terminal failure blocks later changes for that entity until an operator replays it. Other entities can proceed. [Delivery](docs/CLAIMS.md#delivery), [recovery](docs/CLAIMS.md#recovery) |

## Reproduce the case

From the repository root on Linux with CPython 3.13 and SQLite 3.46.1 or later, run these commands. The demo provisions its own keys, starts the signed feed and flaky target on ephemeral loopback ports, and cleans up its private workspace. The candidate gate also builds and verifies a release bundle. [Demo and release](docs/CLAIMS.md#demo-and-release), [host scope](docs/CLAIMS.md#trust-boundaries).

```sh
python3 -I -B scripts/demo.py
python3 -I -B scripts/verify_stress.py
python3 -I -B scripts/verify_candidate.py
```

The seeded stress fixture submits **5,017 operations**. Its independent model checks each admission and the final inbox, watermarks, checkpoints, active DLQ and target effects. Of 5,009 admitted events, 4,530 arrived out of order and were superseded, 478 reached the target and one remained in the DLQ. The sink saw 485 POSTs, applied 478 effects and recorded zero duplicate writes or causal regressions. [Stress evidence](docs/CLAIMS.md#stress-oracle).

## CLI walkthrough

The following shell session exercises the webhook path from a trusted source checkout. The same commands are available through the wheel's `webhook-bridge` entry point. The example policy puts the two orders feeds in one ordering namespace. [Command surface](docs/CLAIMS.md#commands).

```sh
umask 077
work=$(mktemp -d /tmp/webhook-walk-XXXXXXXX)
trap 'rm -r -- "$work"' EXIT
policy=examples/bridge.policy.json
ring="$work/private/secrets.json"
db="$work/inbox"
now=$(date +%s)
bridge() { python3 -B -m webhook_bridge "$@"; }

python3 -B - "$work" "$policy" "$now" <<'PY'
import json, sys
from pathlib import Path
from scripts.loopback import private_ring

directory, policy_path, timestamp = sys.argv[1:]
sources = json.loads(Path(policy_path).read_text())["sources"]
private_ring(Path(directory), [source["source_id"] for source in sources])
event = dict(idempotency_key="invoice-1", event_type="record.updated", entity_type="record",
             entity_id="invoice-1", source_sequence=1, occurred_at_unix=int(timestamp),
             data={"cents": 1250})
(Path(directory) / "event").write_text(json.dumps(event))
PY

bridge validate-policy --policy "$policy"
bridge init-db --policy "$policy" --db "$db" --now-unix "$now"
signature=$(bridge sign-webhook --secrets-file "$ring" --source billing_webhooks \
  --key-id current --timestamp "$now" --payload-file "$work/event" |
  python3 -I -B -c 'import json,sys; print(json.load(sys.stdin)["header"])')
bridge ingest-webhook --policy "$policy" --secrets-file "$ring" --db "$db" \
  --source billing_webhooks --signature "$signature" --payload-file "$work/event" --now-unix "$now"
bridge verify-ledger --db "$db" --policy "$policy"
```

For an operator-run feed and target, substitute their loopback URLs below. The feed must verify the signed request and sign each page with the poll source's ring. The target must implement idempotency. The demo above supplies both peers for a self-contained run. [Checkpointing](docs/CLAIMS.md#checkpointing), [delivery](docs/CLAIMS.md#delivery).

```sh
bridge poll-sync --policy "$policy" --db "$db" --secrets-file "$ring" --source orders_poll \
  --endpoint-url http://127.0.0.1:8101/feed --now-unix "$(date +%s)"
bridge deliver-batch --policy "$policy" --db "$db" --target-url http://127.0.0.1:8102/target \
  --worker-id sender --now-unix "$(date +%s)" --max-events 20
bridge recover-leases --policy "$policy" --db "$db" --worker-id recovery --now-unix "$(date +%s)"
bridge dlq-list --db "$db" --policy "$policy" --limit 20
```

Choose an active event sequence from the list. Inspect its payload and delivery history, fix the target, then explicitly replay the event. Run the worker again to deliver it. Admission denials and unsuccessful batches return a JSON receipt and exit 3. Invalid inputs and store or poll transport errors exit 2. [Recovery](docs/CLAIMS.md#recovery), [command surface](docs/CLAIMS.md#commands).

```sh
bridge dlq-inspect --db "$db" --policy "$policy" --event-seq "$event_seq"
bridge dlq-replay --db "$db" --policy "$policy" --event-seq "$event_seq" \
  --worker-id operator --now-unix "$(date +%s)"
bridge verify-ledger --db "$db" --policy "$policy"
```

## Measured performance

**Huawei · CPython 3.13.18 · SQLite 3.54.1 · 2026-12-10 · 3 trials**

| Stage (5,000 events) | Median ms | Events/s | Peak RSS, KiB |
|---|---:|---:|---:|
| Signed webhook ingestion | 4,881.767 | 1,024.219 | 33,412 |
| Signed multi-page poll sync | 569.271 | 8,783.157 | 43,984 |
| Fenced loopback target delivery | 62,069.493 | 80.555 | 67,448 |
| Dual-chain ledger verification | 427.677 | 11,691.055 | 35,732 |

Each stage processes 5,000 events. Push ingestion uses its own store. Polling, delivery and verification use a second store in sequence. Throughput is 5,000 divided by median elapsed seconds. Peak RSS is the largest stage-process high-water mark across the trials in KiB. Setup and peer startup occur outside the timed interval. These measurements describe this synthetic local workload. Reproduce them with `python3 -I -B scripts/benchmark.py`. [Benchmark methodology](docs/CLAIMS.md#benchmark).

## Trust boundaries and limitations

- **Remote effects.** A POST can succeed before its settlement commits. Retries provide at-least-once delivery attempts. Exactly-once side effects require the target to persist the `Idempotency-Key` atomically with its effect. A fencing token protects local settlement. [Delivery](docs/CLAIMS.md#delivery)
- **Operator control.** The operator controls the policy, private 0400/0600 single-link secret ring, database directory and parents, clock, and literal `http://127.0.0.1:<port>/<path>` peers. The two orders feeds need a common sequence domain to share a watermark. [Host scope](docs/CLAIMS.md#trust-boundaries), [ordering](docs/CLAIMS.md#ordering)
- **Audit custody.** Retain `head_chain_sha256` and `delivery_head_chain_sha256` out of band to detect a privileged local rewrite. Store the relevant policy to check the exact historical lease and retry schedule. [Ledger verification](docs/CLAIMS.md#ledger-verification)
- **Platform and release scope.** The runtime relies on Linux `/proc/self/fd`, local filesystem locking and fsync, and SQLite STRICT tables in DELETE rollback-journal mode. Bundle publication requires Linux `renameat2` with no replacement. This source candidate awaits independent review. Hosted CI, the physical Lenovo gate and release publication are later steps. [Host scope](docs/CLAIMS.md#trust-boundaries), [demo and release](docs/CLAIMS.md#demo-and-release)
