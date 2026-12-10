# Utility 6 status

## Completed

Step 1 was committed at `7bbdd63cfb8a10e1061aa580922837f9baceb7c9` with 190 unit tests and 58 assertion-killed mutations.

Step 2 was committed at `d10de8e22fe65bfc5f28dc45440254e9224c3c4a` with 268 unit tests and 98 assertion-killed mutations.

Step 3 was committed at `9d130c9903777e514d2cc90d7c0ce5aff002e667` with 327 unit tests and 140 assertion-killed mutations.

Step 4 was committed at `2d46225560076188ed315657a5df109adddf9b09` with 384 unit tests and 161 assertion-killed mutations.

Step 4 added a signed multi-source stress fixture, an independent reference model, 200 randomized operation histories, a three-trial benchmark and a self-contained demo. It preserved the Step 3 runtime and wheel.

On the seeded workload, 5,017 admission decisions yielded 5,009 inbox rows. Of those rows, 4,530 were superseded, 478 were delivered and one remained in the DLQ. The sink received 485 POSTs and applied 478 distinct effects in causal order. The stress gate verifies both audit chains and compares the complete deterministic projections. The smaller release demo recovered one lease and replayed one dead letter.

The private Huawei benchmark receipt records median rates of 1,024.219 signed webhook admissions/s, 8,783.157 polled events/s, 80.555 fenced target deliveries/s and 11,691.055 verified events/s. Each stage processed 5,000 events in each of three fresh trials. See `README.md` for time and memory measurements and `docs/CLAIMS.md` for the evidence index.

## Released v1.0.0

Hosted Tests run #48492915429 rejected Ubuntu 24.04's SQLite 3.45.1 at the former 3.46.1 version guard. The companion Secret scan run #48492915482 passed. The bridge now requires SQLite 3.37.0 or newer for STRICT tables and `PRAGMA table_list`. Ubuntu 24.04 (3.45.1), Debian 13 (3.46.1) and openSUSE Tumbleweed (3.54.1) meet this floor.

The v1.0.0 gate covered 385 tests and 163 mutations. The boundary test initializes and verifies a fresh database under each reported SQLite version. It expects rejection at 3.36.9 and acceptance at 3.37.0 and 3.45.1. The mutation suite checks both a floor that is too low and the former 3.46.1 floor. The source change updates the wheel, manifest and checksum index.

| Artifact or projection | SHA-256 |
|---|---|
| Stress oracle | `abaad9289d6cb7eaba7512f8161441836cd4d8c1d6e7f8b683c15f703d9c8d9c` |
| Stress outputs | `47657cb3734e14ddcfeca82bcf3cc4e690dcae3622b1039e14c4c41143811afc` |
| Benchmark deterministic outputs | `6611e4b977d5bfaac0c3ba1d4ec2c7d873f7b9f245210fc1f076170b896c74c4` |
| Stored wheel | `e9f4a776634aa24bd12a6bd637350a5cd4247d3614f8ca56155e5770bf1b47e4` |
| Architecture SVG | `e8ac015c8d475c22d38062c3f6f338665b13e4d89888a0bdb2dba48502983ede` |
| Before evidence JSON | `f5da96a0d3e3fbb22f163d18f484b31abc69cb5655f3e8e3af16d32198306007` |
| After evidence JSON | `451a139da5802a75add8595e09e77f97d5dea2f05625c8c5ae8552ec0951d83a` |
| Before PNG | `b690f40451e31adf445ad7368b38dc58e539c3831f7438dfa09fc9d0cca8ecce` |
| After PNG | `30301a3c0258c83d5d5c855f596b769c39917df09fe47221b9be18f21a232c3a` |
| Release manifest | `8cf399600f556c9c77659dc1ebef7189c57cb1e6e8ffae970b7972ecc6deb9d5` |
| SHA256SUMS | `48e41b4c13bf14739a9067021ea566fce7ac89b16f16f43979a23f4f961e427f` |

The v1.0.0 tag points to commit `5e2c9b6a311921b0b5c13d9344c08ea3ef2e538b`, tree `4f38f70164facddffb139d781c4e6ee4a8972c7a`. The release closeout at `010310238892cd7b4af1c6cb8902eaf5c5b65bba` on `closeout/utility6-v1.0.0` records GitHub release ID `476355361`, successful hosted Ubuntu gates and the physical Lenovo verification. The table above records the v1.0.0 candidate bundle.

## v1.0.1 staged candidate

The forward patch bumps the package version and moves diagram labels clear of connector shafts, arrowheads and panel borders. The 2D geometry gate uses conservative glyph widths and exact rational comparisons with stroke widths included. The clearance floor is 8 px for objects against the viewport, labels against paths and panel borders, and adjacent panel borders. Labels are separated by at least 4 px. Delivery documentation distinguishes at-least-once POST attempts, downstream deduplication by atomic `Idempotency-Key` handling, and local SQLite settlement protected by the fencing token.

The gate covers 403 tests and 169 assertion-checked mutations. All 385 v1.0.0 test IDs and the ordered prefix of 163 mutations are retained. The private verified sample is stored under `.git/utility6-v1.0.1/release-candidate/`.

| v1.0.1 artifact or projection | SHA-256 |
|---|---|
| Wheel (ZIP_STORED) | `4116e5d6a407ae6aff459a5febf25913dd8416860b980f2ddb43485bd9383662` |
| Architecture SVG | `80541d7f005f01de7b90bbf88c7ddb66d63fffadcdfedb78d43288cbf9f07f4c` |
| Before evidence JSON | `f5da96a0d3e3fbb22f163d18f484b31abc69cb5655f3e8e3af16d32198306007` |
| After evidence JSON | `451a139da5802a75add8595e09e77f97d5dea2f05625c8c5ae8552ec0951d83a` |
| Before PNG | `b690f40451e31adf445ad7368b38dc58e539c3831f7438dfa09fc9d0cca8ecce` |
| After PNG | `30301a3c0258c83d5d5c855f596b769c39917df09fe47221b9be18f21a232c3a` |
| Release manifest | `c1ba4505fba5e84d4d7c665d6737e36c0129646fcfb182033ed0840bea6817ff` |
| SHA256SUMS | `c59d353492a7a0aa30e7573576fcd60aebef679f8f663507911821374b301fca` |
| Stress oracle | `abaad9289d6cb7eaba7512f8161441836cd4d8c1d6e7f8b683c15f703d9c8d9c` |
| Stress outputs | `47657cb3734e14ddcfeca82bcf3cc4e690dcae3622b1039e14c4c41143811afc` |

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

Independent read-only review of the staged v1.0.1 patch.

## Six-step trajectory

1. Policy contract, key-ring HMAC webhook verification, idempotent and conflict-detecting SQLite STRICT inbox, hash-chained admission audit log, CI and offline wheel.
2. Multi-source cursor-checkpointed API poll sync and monotonic entity high-water-mark ordering, including `superseded` stale-event protection.
3. Bounded exponential-backoff delivery worker, crash-safe lease recovery, inspectable Dead-Letter Queue (DLQ) and replay CLI.
4. Loopback HTTP/1.1 bridge and flaky-sink fault-injection stress oracle (5,000+ events), repeatable benchmark, generated `docs/architecture.svg`, case-study `README.md`, `docs/CLAIMS.md` and release candidate bundle.
5. Authorized GitHub push, green hosted `tests.yml` and `secret-scan.yml`, and physical Lenovo Debian 13 clean-room gate.
6. Isolated `/tmp` OBS walkthrough (`ffmpeg -fps_mode passthrough`), claims audit, `v1.0.0` release, `closeout/` ref and 1-page Specialist Briefing.
