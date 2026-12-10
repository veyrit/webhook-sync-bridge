# Utility 6 status

## Completed

Step 1 was committed at `7bbdd63cfb8a10e1061aa580922837f9baceb7c9` with 190 unit tests and 58 assertion-killed mutations.

## Step 2 Staged Candidate

Push and pull admissions share a monotonic watermark per ordering namespace and entity. A stale event remains available for idempotency tracking and audit as superseded. The loopback HTTP/1.1 poller signs requests, authenticates cursor-bound responses, and checkpoints each fully admitted page in a single inbox, watermark and audit transaction. The ledger verifier reconstructs ordering from the inbox and checks each source checkpoint against the audit history.

The candidate gate exercises 268 unit tests and 98 targeted mutations, including both clean controls. The wheel fixture compares the source and installed CLI on the five-attempt Step 1 audit head and a signed multi-page poll sharing its ordering namespace with webhook events.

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
- Step 1 and Step 2 use different pre-release table definitions at user_version 1. Keep the original Step 1 store and initialize a fresh Step 2 database.

## Exact Next Atomic Step

Step 3 — Transactional delivery worker, bounded exponential backoff, crash-safe lease recovery & inspectable Dead-Letter Queue

## Six-step trajectory

1. Policy contract, key-ring HMAC webhook verification, idempotent and conflict-detecting SQLite STRICT inbox, hash-chained admission audit log, CI and offline wheel.
2. Multi-source cursor-checkpointed API poll sync and monotonic entity high-water-mark ordering, including `superseded` stale-event protection.
3. Bounded exponential-backoff delivery worker, crash-safe lease recovery, inspectable Dead-Letter Queue (DLQ) and replay CLI.
4. Loopback HTTP/1.1 bridge and flaky-sink fault-injection stress oracle (5,000+ events), repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` and release candidate bundle.
5. Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.
6. Isolated `/tmp` OBS walkthrough (`ffmpeg -fps_mode passthrough`), claims audit, `v1.0.0` release, `closeout/` ref and 1-page Specialist Briefing.
