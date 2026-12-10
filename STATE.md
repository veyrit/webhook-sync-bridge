# Utility 6 status

## Completed

Step 1 was committed at `7bbdd63cfb8a10e1061aa580922837f9baceb7c9` with 190 unit tests and 58 assertion-killed mutations.

Step 2 was committed at `d10de8e22fe65bfc5f28dc45440254e9224c3c4a` with 268 unit tests and 98 assertion-killed mutations.

Step 3 was committed at `9d130c9903777e514d2cc90d7c0ce5aff002e667` with 327 unit tests and 140 assertion-killed mutations.

## Step 4 Staged Candidate

The source candidate adds a signed multi-source stress fixture, an independent reference model, 200 randomized operation histories, a three-trial benchmark and a self-contained demo. The gate runs 384 unit tests and 161 mutations. The Step 3 runtime and wheel are identical in this slice.

On the seeded workload, 5,017 admission decisions yielded 5,009 inbox rows. Of those rows, 4,530 were superseded, 478 were delivered and one remained in the DLQ. The sink received 485 POSTs and applied 478 distinct effects in causal order. The stress gate verifies both audit chains and compares the complete deterministic projections. The smaller release demo recovered one lease and replayed one dead letter.

The private Huawei benchmark receipt records median rates of 1,024.219 signed webhook admissions/s, 8,783.157 polled events/s, 80.555 fenced target deliveries/s and 11,691.055 verified events/s. Each stage processed 5,000 events in each of three fresh trials. See `README.md` for time and memory measurements and `docs/CLAIMS.md` for the evidence index.

| Artifact or projection | SHA-256 |
|---|---|
| Stress oracle | `abaad9289d6cb7eaba7512f8161441836cd4d8c1d6e7f8b683c15f703d9c8d9c` |
| Stress outputs | `47657cb3734e14ddcfeca82bcf3cc4e690dcae3622b1039e14c4c41143811afc` |
| Benchmark deterministic outputs | `6611e4b977d5bfaac0c3ba1d4ec2c7d873f7b9f245210fc1f076170b896c74c4` |
| Stored wheel | `a380fbb4f98fc6119baf4c3d33d6b677408ec17c28cb5226d268acf1da507fb7` |
| Architecture SVG | `e8ac015c8d475c22d38062c3f6f338665b13e4d89888a0bdb2dba48502983ede` |
| Before evidence JSON | `f5da96a0d3e3fbb22f163d18f484b31abc69cb5655f3e8e3af16d32198306007` |
| After evidence JSON | `451a139da5802a75add8595e09e77f97d5dea2f05625c8c5ae8552ec0951d83a` |
| Before PNG | `b690f40451e31adf445ad7368b38dc58e539c3831f7438dfa09fc9d0cca8ecce` |
| After PNG | `30301a3c0258c83d5d5c855f596b769c39917df09fe47221b9be18f21a232c3a` |
| Release manifest | `49051a66a1c79c4c24683790a75f2d5c4efac74955fbc1109b6473b47cb2f837` |
| SHA256SUMS | `9bde4c707ff35eb39c9b5e6bc2e39e6e1bec08dccca5e5bba3a803a11aa70128` |

The candidate awaits independent read-only agy Auditor review.

## Known Edge Cases

- A reserialized event needs a fresh HMAC for its new bytes. Equivalent JSON still produces the original payload digest.
- A retiring key can authenticate an outstanding delivery within the skew window. New signatures require an active key.
- A conflict can share the identity of a previously admitted event. Its audit record is separate and the original inbox row survives unchanged.
- For an unknown source that cannot be represented as a policy slug, the denial receipt and audit row use an empty source ID.
- Private file permissions and single-link checks apply to keys and databases. Source and policy checkouts can use mode 0664.
- The local chain can be recomputed by an operator with write access. An independently retained head provides a comparison point.
- Distinct sources can share a namespace when they use the same sequence domain. Changing the namespace of a populated source is a store error.
- Each nonempty page must advance its cursor. An empty terminal page echoes the requested cursor. A denied later page preserves the earlier committed prefix.
- Each pre-release slice uses exact table definitions at user_version 1. Initialize a fresh Step 3/4 database and retain the originating verifier for older stores.
- Recovery fences a stalled worker's settlement. The target handles duplicate POSTs using the stable idempotency key, including when a crash separates a remote effect from local settlement.
- Delivery audit heads depend on fresh random lease tokens. Wheel verification independently checks the chain in each run and compares receipts using the originating audit sequence for each token and derived hash.

## Exact Next Atomic Step

Step 5 — Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.

## Six-step trajectory

1. Policy contract, key-ring HMAC webhook verification, idempotent and conflict-detecting SQLite STRICT inbox, hash-chained admission audit log, CI and offline wheel.
2. Multi-source cursor-checkpointed API poll sync and monotonic entity high-water-mark ordering, including `superseded` stale-event protection.
3. Bounded exponential-backoff delivery worker, crash-safe lease recovery, inspectable Dead-Letter Queue (DLQ) and replay CLI.
4. Loopback HTTP/1.1 bridge and flaky-sink fault-injection stress oracle (5,000+ events), repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` and release candidate bundle.
5. Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.
6. Isolated `/tmp` OBS walkthrough (`ffmpeg -fps_mode passthrough`), claims audit, `v1.0.0` release, `closeout/` ref and 1-page Specialist Briefing.
