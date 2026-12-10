# Utility 6 status

## Completed

Step 1 was committed at `7bbdd63cfb8a10e1061aa580922837f9baceb7c9` with 190 unit tests and 58 assertion-killed mutations.

Step 2 was committed at `d10de8e22fe65bfc5f28dc45440254e9224c3c4a` with 268 unit tests and 98 assertion-killed mutations.

## Step 3 Staged Candidate

The delivery worker leases one event at a time, releases the SQLite write lock during the POST, and fences settlement with the recorded owner, attempt and token. Causal ordering spans all sources sharing the entity's ordering namespace. The worker schedules bounded retries, recovers expired leases and supports operator inspection and audited DLQ replay.

The candidate gate exercises 327 tests and 140 targeted mutations with clean controls before and after mutation testing. The source and installed-wheel fixtures exercise backoff after two HTTP 503 responses, permanent HTTP 422 rejection, inspection, replay and successful delivery with the original idempotency key. Ledger verification replays the delivery chain and reconciles the inbox and DLQ with and without the policy.

Independent read-only agy Auditor review is the next action for this candidate.

## Known Edge Cases

- A reserialized event needs a fresh HMAC for its new bytes. Equivalent JSON still produces the original payload digest.
- A retiring key can authenticate an outstanding delivery within the skew window. New signatures require an active key.
- A conflict can share the identity of a previously admitted event. Its audit record is separate and the original inbox row survives unchanged.
- For an unknown source that cannot be represented as a policy slug, the denial receipt and audit row use an empty source ID.
- Private file permissions and single-link checks apply to keys and databases. Source and policy checkouts can use mode 0664.
- The local chain can be recomputed by an operator with write access. An independently retained head provides a comparison point.
- Distinct sources can share a namespace when they use the same sequence domain. Changing the namespace of a populated source is a store error.
- Each nonempty page must advance its cursor. An empty terminal page echoes the requested cursor. A denied later page preserves the earlier committed prefix.
- Each pre-release slice uses exact table definitions at user_version 1. Initialize a fresh Step 3 database and retain the originating verifier for older stores.
- Recovery fences a stalled worker's settlement. The target handles duplicate POSTs using the stable idempotency key, including when a crash separates a remote effect from local settlement.
- Delivery audit heads depend on fresh random lease tokens. Wheel verification independently checks the chain in each run and compares receipts using the originating audit sequence for each token and derived hash.

## Exact Next Atomic Step

Step 4 — 5,000+ event loopback HTTP & flaky-sink fault-injection stress oracle, repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` & release candidate bundle

## Six-step trajectory

1. Policy contract, key-ring HMAC webhook verification, idempotent and conflict-detecting SQLite STRICT inbox, hash-chained admission audit log, CI and offline wheel.
2. Multi-source cursor-checkpointed API poll sync and monotonic entity high-water-mark ordering, including `superseded` stale-event protection.
3. Bounded exponential-backoff delivery worker, crash-safe lease recovery, inspectable Dead-Letter Queue (DLQ) and replay CLI.
4. Loopback HTTP/1.1 bridge and flaky-sink fault-injection stress oracle (5,000+ events), repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` and release candidate bundle.
5. Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.
6. Isolated `/tmp` OBS walkthrough (`ffmpeg -fps_mode passthrough`), claims audit, `v1.0.0` release, `closeout/` ref and 1-page Specialist Briefing.
