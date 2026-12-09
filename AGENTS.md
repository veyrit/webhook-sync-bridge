# Webhook sync bridge

The Step 1 CLI runs offline with CPython 3.13 and SQLite 3.46.1 or later. Pass the policy, secret ring and database paths explicitly. `policy.py` admits bounded regular files, defines strict JSON parsing and computes the canonical policy digest. `auth.py` admits private key rings and authenticates the exact payload bytes. `payload.py` validates the authenticated envelope. `store.py` owns the SQLite transactions, audit chain and read-only ledger verifier.

## Admission

A ring covers every policy source. Key IDs are local to their source, key material is unique across the ring, and each source has an active key. Active keys can sign. Retiring keys can verify outstanding deliveries. Both the source and key ID participate in the length-prefixed HMAC along with the timestamp and raw bytes. Authentication, including the replay window check, precedes all event JSON parsing. Limit raw bytes before opening the store.

`BEGIN IMMEDIATE` serializes each decision with its audit append. The identity of a delivery is the pair of source ID and idempotency key. A retry with the same canonical semantic digest increments the existing row's duplicate count. A changed envelope under the same identity returns a conflict receipt and preserves the original inbox row. Auth and schema failures record a raw-body digest. Audit rows contain no raw payload text or key material.

## Storage and trust

Use an operator-controlled database directory and parent path. SQLite reopens named files and manages adjacent rollback journals. The operator controls the namespace, file contents, policy, secret provisioning, system clock and processes running as the service account. Protect the entire directory from untrusted writers throughout each connection. Only use a local filesystem supporting SQLite locking and durable fsync. The inbox contains application data and needs the same protections as its database.

The writable database is an owned 0600 regular file with one link. A verifier may also open an owned 0400 file. The store uses SQLite STRICT tables, FULL synchronous writes and DELETE rollback journaling. WAL and SHM sidecars disqualify a database. The read-only verifier checks the schema, sequence, chained digests and reconciliation in a single snapshot. Preserve audit heads independently if evidence must survive a privileged rewrite or rollback of the whole database.

## Candidate verification

Run `python3.13 -I -B scripts/verify_candidate.py`. The gate uses private 0700 staging directories under `/tmp`, including on Debian 13 where a 0002 umask yields 0775 directories and 0664 source files. Keep test keys, databases and wheels inside those temporary trees. The gate writes its atomic `candidate.json` in temporary storage and prints the report before cleanup.

Compare canonical JSON receipts, audit heads and normalized ZIP_STORED wheel bytes across hosts. SQLite writes the library version into database header bytes 96 through 99. Compression output can also vary between zlib implementations. Raw SQLite files and deflated archives are unsuitable cross-host digest fixtures.
