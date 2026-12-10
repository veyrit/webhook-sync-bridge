# Evidence for the case study

Each section identifies the implementation and a test that exercises the stated behavior. All counts describe the named synthetic workload.

## Admission

`webhook_bridge/auth.py::verify_webhook_signature` authenticates raw bytes under the source and key ID before parsing. A retiring key can verify an outstanding event. After authentication, `webhook_bridge/store.py::_admit_event` compares canonical payload digests for the same source and idempotency key. A semantic retry increments the duplicate count. A conflict leaves the original row intact. See `tests/test_auth.py::AuthTests.test_parse_only_after_authentication`, `tests/test_auth.py::AuthTests.test_retiring_verification` and `tests/test_store.py::StoreTests.test_conflict_preserves_inbox`.

## Checkpointing

`webhook_bridge/poll.py::poll_sync` signs the requested path and authenticates the returned page against the requested cursor. A page commits its events and checkpoint together. A denied page leaves earlier commits available for resume. See `tests/test_poll.py::PollTests.test_page_conflict_atomic`, `tests/test_poll.py::PollTests.test_truncation_and_resume` and `tests/test_stress.py::StressTests.test_poll_prefix_and_denial`.

## Ordering

`webhook_bridge/store.py::_admit_event` compares the incoming sequence with the watermark for its namespace, entity type and entity ID. An equal or older sequence is admitted as superseded. A shared namespace requires feeds with comparable sequence numbers. See `tests/test_ordering.py::OrderingTests.test_equal_sequence_is_superseded` and `tests/test_ordering.py::OrderingTests.test_stale_poll_shares_webhook_watermark`.

## Delivery

`webhook_bridge/store.py::claim_next_delivery` checks earlier unfinished events for the same entity. `webhook_bridge/delivery.py::deliver_batch` sends the POST outside the write transaction. `webhook_bridge/store.py::settle_delivery` checks the fencing token before settlement. Outbound HTTP POST attempts are at-least-once. A crash after the target applies an effect can cause the worker to POST again with the same `Idempotency-Key`. The target must check and persist that key atomically with the effect to suppress a duplicate. The fixture exercises this crash window. See `tests/test_store.py::StoreTests.test_causal_predecessor_blocks_until_delivered`, `tests/test_delivery.py::DeliveryTests.test_wire_contract` and `tests/test_delivery.py::DeliveryTests.test_crash_after_target_effect`.

## Recovery

`webhook_bridge/store.py::recover_expired_leases` reschedules expired leases with backoff or dead-letters an exhausted event. A permanent rejection enters the DLQ immediately. Inspecting the DLQ exposes event metadata, payload and attempt history. Explicit `webhook_bridge/store.py::replay_dlq` resets the attempt budget and preserves the event identity and generation history. See `tests/test_store.py::StoreTests.test_recovery_boundary_and_fencing`, `tests/test_store.py::StoreTests.test_dlq_list_and_inspect_readonly` and `tests/test_store.py::StoreTests.test_repeated_dlq_replay_generation`.

## Ledger verification

`webhook_bridge/store.py::verify_ledger` checks both hash chains in one read snapshot and reconciles materialized delivery state, watermarks, checkpoints and active dead letters. A supplied policy enables exact lease and backoff checks. Someone able to replace the entire database can also replace the heads. A trusted out-of-band copy gives the operator a comparison point. See `tests/test_store.py::StoreTests.test_chain_tamper`, `tests/test_delivery_ledger.py::DeliveryLedgerTests.test_independent_delivery_chain` and `tests/test_delivery_ledger.py::DeliveryLedgerTests.test_lease_duration`.

## Stress oracle

At seed 20261210 the workload records 5,017 admission decisions. The independent `scripts/stress_data.py::Reference.ingest` and `scripts/stress_data.py::Reference.expected` model the operations. `scripts/verify_stress.py::exercise` runs real signed ingress and loopback delivery, including a committed poll prefix and crash after a target effect. `scripts/verify_stress.py::check_outputs` compares admissions, digests, watermarks, cursor, inbox and sink outcomes. The 485 target POSTs produced 478 distinct effects, no duplicate effects and no regressions in sequence. The final inbox contains 478 delivered, 4,530 superseded and one dead-lettered event. See `tests/test_stress.py::StressTests.test_causal_regression`, `tests/test_stress.py::StressTests.test_crash_retry_posts` and `tests/test_stress.py::StressTests.test_repeated_fresh_key_runs`. An additional 200 isolated seeded histories vary operation order and check the model against both ledger verification modes in `tests/test_properties.py::PropertyTests.test_randomized_admission_and_delivery`.

## Benchmark

`scripts/benchmark.py::benchmark` aggregates three fresh 5,000-event measurements per stage. `scripts/benchmark.py::trial_stage` times ingestion, polling, delivery or verification in its own process. The case study reports the median duration, derived throughput and largest per-process peak RSS across trials. Canonical output projections must agree for all trials. Time, ports and random lease material are excluded from that comparison. See `tests/test_benchmark.py::BenchmarkTests.test_stage_measurements` and `tests/test_benchmark.py::BenchmarkTests.test_output_inventory`.

## Commands

`webhook_bridge/cli.py::parser` defines the command surface, and `webhook_bridge/cli.py::execute` maps outcomes to receipts and exit codes. `scripts/verify_wheel.py::exercise` runs source and installed entry points through the same fixtures. See `tests/test_cli.py::CliTests.test_rejection_exit_and_receipt`, `tests/test_cli.py::CliTests.test_poll_transport_error` and `tests/test_cli.py::CliTests.test_delivery_rejection_exits`. The walkthrough uses the three sources in `examples/bridge.policy.json`.

## Demo and release

`scripts/demo.py::run_demo` drives the signed feed and idempotent target with ephemeral secrets. `scripts/release_candidate.py::build` packages its deterministic before/after projections with the wheel and `docs/architecture.svg`. `scripts/evidence_png.py::stored_stream` emits uncompressed DEFLATE blocks. `scripts/release_candidate.py::verify_tree` checks the closed inventory, permissions, checksums and pinned manifest before publication. `scripts/architecture.py::render` generates the diagram. See `tests/test_release_candidate.py::PngTests.test_stored_block_boundaries`, `tests/test_release_candidate.py::ReleaseTests.test_content_manifest`, `tests/test_release_candidate.py::ReleaseTests.test_extra_entry` and `tests/test_architecture.py::ArchitectureTests.test_generated_diagram`.

Version 1.0.1 changes the diagram and package metadata. The bridge runtime is byte-identical to v1.0.0. The gate runs 403 tests and 169 mutations, including regression tests that place a label on the old replay connector and just inside each clearance limit. `scripts/architecture.py::validate` measures conservative text bounds, stroked connectors (including arrowhead wings) and panel borders using exact rational arithmetic. Labels need 8 px from connectors and panel borders, panels need 8 px between their strokes, and every drawn object except the background needs an 8 px viewport margin. Text pairs need 4 px. See `tests/test_architecture.py::ArchitectureTests.test_generated_clearance_measurements` and `tests/test_architecture.py::ArchitectureTests.test_replay_history_old_connector_collision`.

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

## Trust boundaries

The operator supplies time, source policy, secret material and the filesystem containing the database. `webhook_bridge/auth.py::load_secrets` checks the private single-link key file. `webhook_bridge/store.py::_connection` uses a descriptor-based Linux path, SQLite STRICT schema, local locking and DELETE rollback journal. `webhook_bridge/poll.py::validate_endpoint` accepts the literal IPv4 loopback host and a constrained path. Release publication uses the Linux no-replace rename in `scripts/release_candidate.py::_publish`. The supported runtime is CPython 3.13 and SQLite 3.37.0 or newer on Linux. The version guard admits the releases that provide STRICT tables and `PRAGMA table_list`. The boundary cases are exercised in `tests/test_store.py::VersionFloorTests.test_sqlite_version_floor`. See `tests/test_cli.py::CliTests.test_poll_invalid_endpoint`, `tests/test_cli.py::CliTests.test_umask_equivalence` and `tests/test_release_candidate.py::ReleaseTests.test_concurrent_destination`.
