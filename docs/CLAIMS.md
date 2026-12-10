# Evidence for the case study

Each section identifies the implementation and a test that exercises the stated behavior. All counts describe the named synthetic workload.

## Admission

`webhook_bridge/auth.py::verify_webhook_signature` authenticates raw bytes under the source and key ID before parsing. A retiring key can verify an outstanding event. After authentication, `webhook_bridge/store.py::_admit_event` compares canonical payload digests for the same source and idempotency key. A semantic retry increments the duplicate count. A conflict leaves the original row intact. See `tests/test_auth.py::AuthTests.test_parse_only_after_authentication`, `tests/test_auth.py::AuthTests.test_retiring_verification` and `tests/test_store.py::StoreTests.test_conflict_preserves_inbox`.

## Checkpointing

`webhook_bridge/poll.py::poll_sync` signs the requested path and authenticates the returned page against the requested cursor. A page commits its events and checkpoint together. A denied page leaves earlier commits available for resume. See `tests/test_poll.py::PollTests.test_page_conflict_atomic`, `tests/test_poll.py::PollTests.test_truncation_and_resume` and `tests/test_stress.py::StressTests.test_poll_prefix_and_denial`.

## Ordering

`webhook_bridge/store.py::_admit_event` compares the incoming sequence with the watermark for its namespace, entity type and entity ID. An equal or older sequence is admitted as superseded. A shared namespace requires feeds with comparable sequence numbers. See `tests/test_ordering.py::OrderingTests.test_equal_sequence_is_superseded` and `tests/test_ordering.py::OrderingTests.test_stale_poll_shares_webhook_watermark`.

## Delivery

`webhook_bridge/store.py::claim_next_delivery` checks earlier unfinished events for the same entity. `webhook_bridge/delivery.py::deliver_batch` sends the POST outside the write transaction. `webhook_bridge/store.py::settle_delivery` checks the fencing token before settlement. A crash can separate a successful remote effect from its local receipt. The fixture's target atomically records an idempotency key and an effect, so two POSTs after such a crash can produce one effect. See `tests/test_store.py::StoreTests.test_causal_predecessor_blocks_until_delivered`, `tests/test_delivery.py::DeliveryTests.test_wire_contract` and `tests/test_delivery.py::DeliveryTests.test_crash_after_target_effect`.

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

## Trust boundaries

The operator supplies time, source policy, secret material and the filesystem containing the database. `webhook_bridge/auth.py::load_secrets` checks the private single-link key file. `webhook_bridge/store.py::_connection` uses a descriptor-based Linux path, SQLite STRICT schema, local locking and DELETE rollback journal. `webhook_bridge/poll.py::validate_endpoint` accepts the literal IPv4 loopback host and a constrained path. Release publication uses the Linux no-replace rename in `scripts/release_candidate.py::_publish`. The supported runtime is CPython 3.13 and SQLite 3.37.0 or newer on Linux. The version guard admits the releases that provide STRICT tables and `PRAGMA table_list`. The boundary cases are exercised in `tests/test_store.py::VersionFloorTests.test_sqlite_version_floor`. See `tests/test_cli.py::CliTests.test_poll_invalid_endpoint`, `tests/test_cli.py::CliTests.test_umask_equivalence` and `tests/test_release_candidate.py::ReleaseTests.test_concurrent_destination`.
