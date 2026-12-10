# Webhook sync bridge

The bridge runs with CPython 3.13 and SQLite 3.37.0 or newer. Pass the policy, secret ring and database paths explicitly. `policy.py` admits bounded regular files, defines strict JSON parsing and computes the canonical policy digest. `auth.py` admits private key rings and authenticates the exact payload bytes. `payload.py` validates the authenticated envelope. `store.py` owns the SQLite transactions, audit chain and read-only ledger verifier.

## Admission

A ring covers every policy source. Key IDs are local to their source, key material is unique across the ring, and each source has an active key. Active keys can sign. Retiring keys can verify outstanding deliveries. Both the source and key ID participate in the length-prefixed HMAC along with the timestamp and raw bytes. Authentication, including the replay window check, precedes all event JSON parsing. Limit raw bytes before opening the store.

`BEGIN IMMEDIATE` serializes each decision with its audit append. The identity of a delivery is the pair of source ID and idempotency key. A retry with the same canonical semantic digest increments the existing row's duplicate count. A changed envelope under the same identity returns a conflict receipt and preserves the original inbox row. Auth and schema failures record a raw-body digest. Audit rows contain no raw payload text or key material.

## Ordering and polling

Each inbox identity is source-scoped. Entity ordering uses the separate tuple of ordering namespace, entity type and entity ID. A source defaults to its own namespace. Configure a shared namespace only for feeds whose sequence numbers refer to the same entity history. Once a source has an inbox row, its namespace is fixed. Both ingress paths insert a pending event only when its sequence advances the watermark. A new event with an equal or lower sequence is retained as superseded. A duplicate preserves its original state.

A source opts into polling through its policy. Run `webhook-bridge poll-sync --policy POLICY --secrets-file RING --db DB --source SOURCE --endpoint-url URL --now-unix SECONDS`. Use a literal HTTP loopback endpoint with an explicit port and an absolute path. Requests bypass proxies and redirects. The poller signs the exact request target with the first active key in lexicographic key-ID order. It verifies the raw response against its requested cursor before parsing the page. Page bytes, event count, pages per run and wall-clock fetch time have policy limits.

The poller fetches outside the database transaction. Under `BEGIN IMMEDIATE` it checks the expected cursor and committed page count, authenticates the page, validates every envelope and checks for conflicts. Inbox rows, watermarks, audit entries and the next cursor then commit together. A page denial commits one audit record. An empty terminal page preserves its checkpoint. Retrying a truncated or interrupted run starts at its last committed cursor. Simultaneous pollers that fetched from an outdated cursor receive a store error.

## Delivery and recovery

The optional root `delivery` policy sets attempt, delay, lease, batch and HTTP timeout limits. Its defaults allow five attempts, a two-second base delay capped at 300 seconds, a 30-second lease, a 50-event batch and a 5000 ms target timeout. The policy digest covers the submitted JSON.

`deliver-batch` claims the earliest eligible event under `BEGIN IMMEDIATE`, commits, POSTs its canonical envelope to the configured loopback target, then settles in a new transaction. A retry, outstanding lease or active dead letter blocks later advancing events for that entity. Unrelated entities can proceed. Superseded events never receive a lease.

A crash after a target applies the POST can cause a second POST. The target must persist the stable `Idempotency-Key` together with its effect to make retries idempotent. Local settlement checks the owner, attempt number and lease token. A worker that loses its lease stops its batch. The audit and DLQ retain classified errors and HTTP status codes.

`recover-leases` recovers attempts at or after expiry. Retryable failures wait for a bounded exponential delay. A permanent rejection or exhausted attempt budget creates a DLQ entry. `dlq-list` shows summary metadata and `dlq-inspect` adds the payload and delivery history. `dlq-replay` resets the attempt budget, preserving the generation count and target idempotency key.

## Storage and trust

Use an operator-controlled database directory and parent path. SQLite reopens named files and manages adjacent rollback journals. The operator controls the namespace, file contents, policy, secret provisioning, system clock and processes running as the service account. Protect the entire directory from untrusted writers throughout each connection. Only use a local filesystem supporting SQLite locking and durable fsync. The inbox contains application data and needs the same protections as its database.

The writable database is an owned 0600 regular file with one link. A verifier may also open an owned 0400 file. The store uses SQLite STRICT tables, FULL synchronous writes and DELETE rollback journaling. WAL and SHM sidecars disqualify a database. The read-only verifier checks the schema, sequence, chained digests and reconciliation in a single snapshot. Preserve audit heads independently if evidence must survive a privileged rewrite or rollback of the whole database.

Steps 3 and 4 use the same pre-release schema at user_version 1 with the exact table definitions in `store.py`. Initialize a fresh store for the source candidate. Preserve older databases with the verifier from their originating commit.

Ledger verification replays inbox events in admission order, reconciles the full watermark table, and checks checkpoint syntax, counters and links to successful audits for each source. The audit frame hashes the authenticated page bytes. To independently verify an opaque checkpoint's exact value, retain the poll receipt or authenticated page for comparison.

The delivery audit has an independent hash chain. Verification reconstructs ten delivery fields per inbox row, checks causal claim order and recovery expiry, and reconciles every active dead letter. Retain the delivery policy used by the worker to verify its exact attempt budget, lease durations and retry delays.

## Candidate verification

Run `python3.13 -I -B scripts/verify_candidate.py`. The gate uses private 0700 staging directories under `/tmp`, including on Debian 13 where a 0002 umask yields 0775 directories and 0664 source files. Keep test keys, databases and wheels inside those temporary trees. The gate writes its atomic `candidate.json` in temporary storage and prints the report before cleanup.

Compare canonical JSON receipts, audit heads and normalized ZIP_STORED wheel bytes across hosts. SQLite writes the library version into database header bytes 96 through 99. Compression output can also vary between zlib implementations. Raw SQLite files and deflated archives are unsuitable cross-host digest fixtures.

## Stress, performance and release evidence

Keep the reference model in `scripts/stress_data.py` independent of `webhook_bridge`. Seed 20261210 determines the workload. Generate secret material and lease tokens afresh. Replay wall-clock scenarios with explicit timestamps. Exercise real loopback HTTP for signed poll responses and target POSTs. Verify both chains on every stress run, then compare the admission history, watermark and cursor tables, delivery dispositions and target effects with the model.

Use `python3.13 -I -B scripts/demo.py` for the small recovery scenario and `python3.13 -I -B scripts/benchmark.py` for a fresh three-trial receipt. Record benchmark times separately from deterministic results. The release gate builds the SVG and two 1000×750 bitmap evidence cards. Their PNG streams use hand-built stored DEFLATE blocks with fixed Adler-32 and CRC-32 checksums. The manifest binds these cards, canonical evidence JSON, the architecture SVG and the stored wheel.

Build with `scripts/release_candidate.py --out DIR` and check with `scripts/release_candidate.py --verify DIR --manifest-sha256 DIGEST` under CPython 3.13. Choose an operator-controlled parent supporting Linux no-replace rename. Every bundle directory is 0700 and each member is an owned, single-link 0600 regular file. Keep the Huawei receipt and verified sample under the private `.git/utility6-step4/` directory. Compare both PNGs, the manifest, wheel, evidence JSON and oracle projections on the two checkout umasks. Exclude lease tokens, delivery chain heads, keys, ports, raw database bytes and durations from cross-host digest fixtures.
