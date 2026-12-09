# Utility 6 status

## Completed

None yet.

## Step 1 Staged Candidate

Policy validation, key-ring signing and verification, webhook admission, idempotent SQLite inbox, chained audit receipts and read-only ledger verification. The candidate includes the offline wheel backend, installation and parity checks, mutation controls, CI workflows and staged-file hook. Independent read-only agy Auditor review precedes any commit.

## Known Edge Cases

- A reserialized event needs a fresh HMAC for its new bytes. Equivalent JSON still produces the original payload digest.
- A retiring key can authenticate an outstanding delivery within the skew window. New signatures require an active key.
- A conflict can share the identity of a previously admitted event. Its audit record is separate and the original inbox row survives unchanged.
- For an unknown source that cannot be represented as a policy slug, the denial receipt and audit row use an empty source ID.
- Private file permissions and single-link checks apply to keys and databases. Source and policy checkouts can use mode 0664.
- The local chain can be recomputed by an operator with write access. An independently retained head provides a comparison point.

## Exact Next Atomic Step

Step 2 — Multi-source cursor-checkpointed API poll sync and entity high-water-mark ordering

## Six-step trajectory

1. Policy contract, key-ring HMAC webhook verification, idempotent and conflict-detecting SQLite STRICT inbox, hash-chained admission audit log, CI and offline wheel.
2. Multi-source cursor-checkpointed API poll sync and monotonic entity high-water-mark ordering, including `superseded` stale-event protection.
3. Bounded exponential-backoff delivery worker, crash-safe lease recovery, inspectable Dead-Letter Queue (DLQ) and replay CLI.
4. Loopback HTTP/1.1 bridge and flaky-sink fault-injection stress oracle (5,000+ events), repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` and release candidate bundle.
5. Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.
6. Isolated `/tmp` OBS walkthrough (`ffmpeg -fps_mode passthrough`), claims audit, `v1.0.0` release, `closeout/` ref and 1-page Specialist Briefing.
