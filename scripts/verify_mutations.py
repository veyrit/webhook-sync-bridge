"""Run isolated, assertion-checked mutations between two full clean controls."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.verify_candidate import copy_inputs
ORDERING = "tests.test_ordering.OrderingTests.test_"
POLL = "tests.test_poll.PollTests.test_"

# Each case changes a single unique fragment and names its behavioral oracle.
CASES = {
    "policy": [
        ("input_duplicate", "if key in obj:", "if False:"),
        ("json_depth_boundary", "if depth > limit:", "if depth > limit + 1:"),
        ("version_bool", "type(value) is int and", "isinstance(value, int) and"),
        ("extra_field", "obj.keys() == set(keys)", "obj.keys() >= set(keys)"),
        ("body_too_big", 'obj["max_body_bytes"], 1, 1_048_576', 'obj["max_body_bytes"], 1, 1_048_577'),
        ("unique_source_limit", 'len(obj["sources"]) <= 32', 'len(obj["sources"]) <= 33'),
        ("duplicate_source", "or source in sources:", ":"),
        ("excessive_skew", 'item["max_skew_seconds"], 1, 86_400', 'item["max_skew_seconds"], 1, 86_401'),
        ("event_count", "EVENT_TYPE, 64", "EVENT_TYPE, 65"),
        ("entity_count", "SLUG, 32", "SLUG, 33"),
        ("event_duplicate", "if len(unique) != len(values):", "if False:"),
        ("concurrent_growth", "os.read(fd, limit + 1 - len(raw))", "os.read(fd, limit - len(raw))"),
        ("symlink", "os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK", "os.O_RDONLY | os.O_NONBLOCK"),
        ("canonical_policy_digest", 'sort_keys=True', 'sort_keys=False'),
        ("namespace_default", '"ordering_namespace", self.source_id)', '"ordering_namespace", None)'),
        ("namespace_explicit", "ordering_namespace=namespace", "ordering_namespace=source"),
        ("namespace_invalid", "if not token(namespace):", "if False:"),
        ("poll_limits", '"max_page_bytes": (1, 4_194_304)', '"max_page_bytes": (1, 4_194_305)'),
    ],
    "auth": [
        ("secret_file_bound", "65_536, private=True", "65_537, private=True"),
        ("too_many_sources", "len(sources) <= 32", "len(sources) <= 33"),
        ("too_many_keys", "len(entries) <= 8", "len(entries) <= 9"),
        ("repeat_key_id", "or key_id in keys:", ":"),
        ("low_variety", "len(set(secret)) < 8", "len(set(secret)) < 7"),
        ("secret_reuse_other_source", "or secret in seen:", ":"),
        ("all_retiring", 'key.status == "active"', 'key.status in ("active", "retiring")'),
        ("retiring_verification", 'or key.status != "active":', ':'),
        ("active_signing_oracle", 'struct.pack(">I", len(part))', 'struct.pack("<I", len(part))'),
        ("cross_source", 'source_id.encode("ascii")', 'b""'),
        ("unknown_key_dummy_comparison", 'hmac.compare_digest(expected, claimed)', 'expected == claimed'),
        ("invalid_mac_before_skew", "if not valid:", "if False:"),
        ("skew_edges", "> source.max_skew_seconds:", ">= source.max_skew_seconds:"),
        ("header_timestamp_overflow", "or int(match[1]) > MAX_INT:", ":"),
        ("header_trailing_newline", "HEADER.fullmatch(header)", "HEADER.match(header)"),
        ("poll_request_key_choice", "min(active)", "max(active)"),
        ("poll_request_frame", 'b"webhook-bridge:v1:poll-req"', 'b"webhook-bridge:v1:sig"'),
        ("poll_response_cursor_bound", '(request_cursor or "").encode("ascii")', 'b""'),
        ("poll_response_frame", 'return _sign(ring, b"webhook-bridge:v1:poll-resp"',
         'return _sign(ring, b"webhook-bridge:v1:poll-req"'),
    ],
    "payload": [
        ("canonical_digest", "dict(obj, source_id=source_spec.source_id)", "dict(obj)"),
        ("structure_depth", "strict_json(text, 16)", "strict_json(text, 17)"),
        ("array_data", 'type(obj["data"]) is not dict', 'type(obj["data"]) not in (list, dict)'),
        ("sequence_zero", 'obj["source_sequence"], 1, MAX_INT', 'obj["source_sequence"], 0, MAX_INT'),
        ("negative_occurrence", 'obj["occurred_at_unix"], 0, MAX_INT', 'obj["occurred_at_unix"], -1, MAX_INT'),
        ("long_key", "{0,127}", "{0,128}"),
        ("surrogate", r"\ud800-\udfff", r"\ud801-\udfff"),
        ("plane_end", "< 0xfffe for char", "< 0xffff for char"),
        ("noncharacter_in_key", "_valid_strings(k) and _valid_strings(v)", "_valid_strings(v)"),
        ("bom", 'or raw_body.startswith(b"\\xef\\xbb\\xbf"):', ':'),
        ("nul", 'b"\\x00" in raw_body or ', ''),
    ],
    "store": [
        ("parent_symlink", "os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW", "os.O_RDONLY | os.O_DIRECTORY"),
        ("database_hardlink", "not in modes or info.st_nlink != 1", "not in modes"),
        ("exclusive_rejects_orphan_journal", 'creating or suffix != "-journal"', 'suffix != "-journal"'),
        ("preexisting_trigger", "if objects != expected:", "if not expected <= objects:"),
        ("wrong_version", 'if conn.execute("PRAGMA user_version").fetchone()[0] != 1:', "if False:"),
        ("policy_bridge_mismatch", "bridge_id != policy.bridge_id", "False"),
        ("chain_frame_independent", 'b"webhook-bridge:v1:audit"', 'b"webhook-bridge:v1"'),
        ("restart_replay", "duplicate_count = duplicate_count + 1", "duplicate_count = duplicate_count + 0"),
        ("conflict_preserves_inbox", 'row["payload_sha256"] == event.payload_sha256:', 'True:'),
        ("chain_tamper", 'or row["chain_sha256"] != _chain(tuple(row)[:-1])', ''),
        ("altered_inbox_data", 'if row["payload_sha256"] != _payload_digest(row):', "if False:"),
        ("replaced_duplicate_count", 'if row["duplicate_count"] != duplicates[key]:', "if False:"),
        ("missing_inbox_row", "if admitted:", "if False:"),
        (ORDERING + "namespace_change_rejected_on_duplicate",
         "if prior is not None and prior[0] != source_spec.ordering_namespace:", "if False:"),
        (ORDERING + "equal_sequence_is_superseded",
         "event.source_sequence > watermark[0]", "event.source_sequence >= watermark[0]"),
        (ORDERING + "advancing_sequence_replaces_watermark",
         "max_source_sequence = excluded.max_source_sequence,",
         "max_source_sequence = entity_watermarks.max_source_sequence,"),
        (ORDERING + "verify_changed_namespace_policy", "namespace != spec.ordering_namespace", "False"),
        (ORDERING + "replay_mismatched_pending", 'row["delivery_state"] != "pending" or', "False or"),
        (ORDERING + "replay_mismatched_superseded", 'row["delivery_state"] != "superseded" or', "False or"),
        (ORDERING + "replay_admission_reason", 'or reason != "ACCEPTED"', "or False"),
        (ORDERING + "watermark_timestamp_tampered", "if persisted != watermarks:", "if False:"),
        (ORDERING + "cursor_invalid_token", "if not token(source) or not token(cursor, CURSOR_TOKEN):",
         "if not token(source):"),
        (ORDERING + "cursor_poll_disabled", "or policy.sources[source].poll is None", "or False"),
        (ORDERING + "cursor_wrong_audit_source", "or tail[0] != source or", "or False or"),
        (ORDERING + "cursor_missing", "if not last_poll.keys() <= cursors.keys():", "if False:"),
        (ORDERING + "cursor_event_counts", '<= row["events_examined"] <= successes:', '<= row["events_examined"]:'),
        (POLL + "concurrent_cursor", "stored_cursor != current_cursor or ", ""),
        (ORDERING + "concurrent_checkpoint_reusing_opaque_cursor",
         "and generation != expected_pages", "and False"),
        (POLL + "hmac_before_json", "if auth.reason_code is not None:", "if False:"),
        (ORDERING + "conflict_preflight_first_conflict",
         'if existing is not None and existing["payload_sha256"] != event.payload_sha256:', "if False:"),
    ],
    "poll": [
        ("endpoint_host", 'parts.hostname != "127.0.0.1"', "False"),
        ("endpoint_scheme", 'parts.scheme != "http"', "False"),
        ("endpoint_path", 'segment in {".", ".."}', 'segment == "."'),
        ("redirect", "_NoRedirectHandler, handler", "handler"),
        ("proxy_disabled", "ProxyHandler({})", "ProxyHandler()"),
        ("header_deadline", "handler.arm(self.sock)", "pass"),
        ("incomplete_body", "if response.length not in (None, 0):", "if False:"),
        ("ambiguous_signature", "if len(signatures) == 1 else", "if signatures else"),
        ("max_events", "len(events) > source_spec.poll.max_events_per_page",
         "len(events) > source_spec.poll.max_events_per_page + 1"),
        ("stagnation", "or cursor == current_cursor ", ""),
        ("cycle", " or cursor in seen_cursors:", ":"),
        ("page_duplicate", "!= len(envelopes):", "< 0:"),
        ("framing", "type(more) is not bool", "False"),
        ("truncation_and_resume", 'receipt["truncated_by_page_limit"] = True',
         'receipt["truncated_by_page_limit"] = False'),
        ("signed_request_cursor_encoding", 'quote(cursor, safe="")', 'quote(cursor, safe=":")'),
    ],
    "cli": [
        ("invalid_policy_abbreviation", "allow_abbrev=False", "allow_abbrev=True"),
        ("sign_body_limit", "args.payload_file, 1_048_576", "args.payload_file, 1_048_577"),
        ("custom_init_time_zero", "if args.now_unix is None else", "if not args.now_unix else"),
        ("ledger_wrong_bridge", "store.verify_ledger(args.db, policy)", "store.verify_ledger(args.db)"),
        ("rejection_exit_and_receipt", '"duplicate_ignored") else 3', '"duplicate_ignored") else 0'),
    ],
}


# Append this slice after every existing case to preserve the historical run order.
LEDGER = "tests.test_delivery_ledger.DeliveryLedgerTests.test_"
HTTP_STATUS = "tests.test_delivery.DeliveryTests.test_status_classification"
DELIVERY_CASES = {
    "policy": [
        ("delivery_limits", '"max_attempts": (1, 20)', '"max_attempts": (1, 21)'),
        ("delivery_limits", '"target_timeout_ms": (100, 30_000)', '"target_timeout_ms": (99, 30_000)'),
        ("delivery_backoff_bounds", "self.max_backoff_seconds < self.base_backoff_seconds", "False"),
        ("delivery_backoff_schedule", "attempt_number - 1, self.max_backoff_seconds",
         "attempt_number, self.max_backoff_seconds"),
        ("delivery_backoff_schedule", "min(self.max_backoff_seconds, self.base_backoff_seconds << exponent)",
         "self.base_backoff_seconds << exponent"),
    ],
    "store": [
        ("causal_predecessor_blocks_until_delivered", "AND earlier.event_seq < e.event_seq",
         "AND earlier.event_seq < 0"),
        ("causal_predecessor_blocks_until_delivered", "AND earlier.entity_id = e.entity_id", ""),
        ("causal_predecessor_blocks_until_delivered", "earlier.delivery_state NOT IN ('delivered', 'superseded')",
         "earlier.delivery_state NOT IN ('delivered', 'superseded', 'dead_lettered')"),
        ("fencing_owner_attempt_token", 'or row["lease_token"] != lease_token', "or False"),
        ("fencing_owner_attempt_token", 'or row["lease_owner"] != worker_id', "or False"),
        ("fencing_owner_attempt_token", 'or row["attempt_count"] != attempt_number', "or False"),
        ("recovery_boundary_and_fencing", "AND lease_expires_at_unix <= ?", "AND lease_expires_at_unix < ?"),
        ("last_expired_attempt_dead_letters", "and attempt < spec.max_attempts:", "and attempt <= spec.max_attempts:"),
        ("repeated_dlq_replay_generation", "delivery_state='pending', attempt_count=0, next_attempt_at_unix=?",
         "delivery_state='pending', attempt_count=attempt_count, next_attempt_at_unix=?"),
        ("repeated_dlq_replay_generation", "generation += 1", "generation = 1"),
        ("dlq_list_and_inspect_readonly", '"truncated": total > limit', '"truncated": total < limit'),
        ("first_lease", "os.urandom(16).hex()", "os.urandom(15).hex()"),
        (HTTP_STATUS, "status in (408, 425, 429)", "status in (425, 429)"),
        (HTTP_STATUS, "status in (408, 425, 429)", "status in (408, 429)"),
        (HTTP_STATUS, "status in (408, 425, 429)", "status in (408, 425)"),
        (HTTP_STATUS, "status in (301, 302, 303, 307, 308)", "status in (301, 303, 307, 308)"),
        (LEDGER + "causal_order", 'and states[event.predecessor].delivery_state != "delivered"', "and False"),
        (LEDGER + "claim_due", "or now < event.next_attempt_at_unix:", ":"),
        (LEDGER + "lease_duration", "duration != spec.lease_seconds", "False"),
        (LEDGER + "attempt_number", "attempt != event.attempt_count + 1 or", "False or"),
        (LEDGER + "settlement_token", 'or event.lease_token != row["lease_token"]', "or False"),
        (LEDGER + "settlement_owner", 'elif event.lease_owner != row["worker_id"]:', "elif False:"),
        (LEDGER + "early_recovery", "now < event.lease_expires_at_unix or", "False or"),
        (LEDGER + "retry_delay", "wait != spec.backoff_seconds(event.attempt_count)", "False"),
        (LEDGER + "exhaustion_limit", "and event.attempt_count != spec.max_attempts", "and False"),
        (LEDGER + "state_projection",
         "if tuple(row)[1:] != tuple(getattr(event, field) for field in _DELIVERY_COLUMNS):", "if False:"),
        (LEDGER + "missing_dlq", "if stored_dlq != active_dlq:", "if False:"),
        (LEDGER + "delivery_chain",
         'or row["chain_sha256"] != _chain(tuple(row)[:-1], domain=b"webhook-bridge:v1:delivery-audit")', ""),
    ],
    "delivery": [
        ("wire_contract", '"X-Bridge-Attempt": str(claim.attempt_number)', '"X-Bridge-Attempt": "0"'),
        ("wire_contract", '"X-Bridge-Lease-Token": claim.lease_token', '"X-Bridge-Lease-Token": ""'),
        ("crash_after_target_effect", ":{claim.event_seq}:", ":{claim.lease_token}:"),
        ("proxy_disabled", "ProxyHandler({})", "ProxyHandler()"),
        ("response_limit", "read_bounded_response(response, 65_536, deadline)",
         "read_bounded_response(response, 65_537, deadline)"),
        ("absolute_deadline", '"retryable", "TARGET_TIMEOUT", 0', '"retryable", "TARGET_TRANSPORT_ERROR", 0'),
        ("arguments_before_claim", "integer(limit, 1, policy.delivery.batch_limit)",
         "integer(limit, 0, policy.delivery.batch_limit)"),
        ("batch_limit", "range(limit)", "range(limit - 1)"),
        ("stale_worker_stops_batch", 'receipt["stale_leases_lost"] += 1', 'receipt["stale_leases_lost"] += 0'),
    ],
}


ARCH = "tests.test_architecture.ArchitectureTests.test_"
RC = "tests.test_release_candidate.ReleaseTests.test_"
STRESS = "tests.test_stress.StressTests.test_"
RELEASE_CASES = {
    "scripts/verify_stress": [
        (STRESS + "audit_parity", "actual[key] == expected[key]", "True"),
        (STRESS + "conservation", 'report["inbox_events"] == sum(states.values())', "True"),
        (STRESS + "unique_effect_count", 'states["delivered"] == len(actual["effects"])', "True"),
        (STRESS + "dlq_conservation", 'states["dead_lettered"] == len(actual["dlq"])', "True"),
        (STRESS + "superseded_post", 'all(seq not in superseded for seq, _ in actual["posts"])', "True"),
        (STRESS + "causal_regression", 'effect["source_sequence"] > last.get(entity, 0)', "True"),
    ],
    "scripts/release_candidate": [
        (RC + "directory_mode", "stat.S_IMODE(info.st_mode) != 0o700", "False"),
        (RC + "file_mode", "stat.S_IMODE(info.st_mode) != 0o600", "False"),
        (RC + "single_link", "or info.st_nlink != 1", "or False"),
        (RC + "extra_entry", "if set(os.listdir(fd)) != expected:", "if False:"),
        (RC + "size_before_read", "if info.st_size > limit:", "if False:"),
        (RC + "wrong_checksum_index", 'if contents["SHA256SUMS"] != metadata["SHA256SUMS"]:', "if False:"),
        (RC + "stale_manifest_pin", "if digest != MANIFEST_SHA256:", "if False:"),
        (RC + "stale_png_pin", "if _digest(contents[path]) != expected:", "if False:"),
        (RC + "wrong_supplied_digest", "if manifest_sha256 is not None and digest != manifest_sha256:", "if False:"),
        (RC + "concurrent_destination", "rename_noreplace = 1", "rename_noreplace = 0"),
    ],
    "scripts/architecture": [
        (ARCH + "stale_diagram", "if raw != render():", "if False:"),
        (ARCH + "script_element", '"title", "desc", "rect", "text", "path"', '"title", "desc", "rect", "text", "path", "script"'),
        (ARCH + "external_attribute", "if element.attrib.keys() - attributes:", "if False:"),
        (ARCH + "external_paint", 'if not re.fullmatch(r"none|#[0-9a-f]{6}", element.get(name, "none")):', "if False:"),
        (ARCH + "stylesheet_processing_instruction", 'or b"<?" in raw:', ":"),
    ],
    "store": [
        ("tests.test_store.VersionFloorTests.test_sqlite_version_floor",
         "sqlite3.sqlite_version_info < (3, 37, 0)", "sqlite3.sqlite_version_info < (3, 46, 1)"),
        ("tests.test_store.VersionFloorTests.test_sqlite_version_floor",
         "sqlite3.sqlite_version_info < (3, 37, 0)", "sqlite3.sqlite_version_info < (3, 36, 9)"),
    ],
}


PATCH_CASES = {
    "scripts/architecture": [
        (ARCH + "connector_clearance", "distance2 < (8 + radius) ** 2", "distance2 < radius ** 2"),
        (ARCH + "panel_inset_clearance", "inset < 8", "inset < 0"),
        (ARCH + "exterior_clearance", "exterior2 < 8 ** 2", "exterior2 == 0"),
        (ARCH + "panel_pair_clearance", "panel_gap2 < 8 ** 2", "panel_gap2 == 0"),
        (ARCH + "viewport_text_margin", "margin < 8", "margin < 0"),
        (ARCH + "text_pair_clearance", "separation2 < 4 ** 2", "separation2 == 0"),
    ],
}


def probe(test):
    # Explicit path insertion under -I ensures execution of the private copy.
    sys.path.insert(0, str(Path.cwd()))
    loader = unittest.defaultTestLoader
    suite = loader.discover("tests", top_level_dir=".") if test == "all" else loader.loadTestsFromName(test)
    result = unittest.TestResult()
    suite.run(result)
    print(json.dumps({
        "ran": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped), "unexpected": len(result.unexpectedSuccesses),
        "expected": len(result.expectedFailures),
        "detail": [f"{case}: {trace.splitlines()[-1]}" for case, trace in result.errors + result.failures],
    }))


def run_tests(tree, test):
    command = [sys.executable, "-I", "-B", str(tree / "scripts/verify_mutations.py"), "--probe", test]
    env = {"PATH": os.defpath, "HOME": str(tree), "TMPDIR": str(tree), "GIT_PAGER": "cat",
           "PIP_NO_INDEX": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(command, cwd=tree, env=env, text=True, capture_output=True,
                            timeout=240 if test == "all" else 60, check=True)
    return json.loads(result.stdout)


def clean_control(tree):
    result = run_tests(tree, "all")
    if result["ran"] < 403 or any(result[key] for key in
                                 ("failures", "errors", "skipped", "unexpected", "expected")):
        raise RuntimeError(f"clean control failed: {result}")
    return result["ran"]


def check_case(job):
    clean, module, test, before, after = job
    test_id = test if test.startswith("tests.") else f"tests.test_{module}.{module.title()}Tests.test_{test}"
    with tempfile.TemporaryDirectory(dir=clean.parent, prefix="mutant-") as directory:
        tree = Path(directory)
        copy_inputs(clean, tree)
        subpath = module if module.startswith("scripts/") else "webhook_bridge/" + module
        path = tree / (subpath + ".py")
        text = path.read_text("utf-8")
        if before == after or text.count(before) != 1:
            return test_id, "mutation must replace one unique fragment"
        mutated = text.replace(before, after, 1)
        try:
            compile(mutated, str(path), "exec")
            path.write_text(mutated, "utf-8")
            result = run_tests(tree, test_id)
        except (SyntaxError, subprocess.SubprocessError, ValueError) as exc:
            return test_id, f"invalid mutation run: {type(exc).__name__}"
        if (result["ran"] != 1 or result["failures"] < 1 or any(result[key] for key in
                ("errors", "skipped", "unexpected", "expected"))):
            return test_id, f"missing assertion kill: {result}"
    return test_id, None


def main():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bridge-mutations-") as directory:
        clean = Path(directory) / "control"
        clean.mkdir(mode=0o700)
        copy_inputs(ROOT, clean)
        before = clean_control(clean)
        jobs = [(clean, module, *case)
                for group in (CASES, DELIVERY_CASES, RELEASE_CASES, PATCH_CASES)
                for module, cases in group.items() for case in cases]
        with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(check_case, jobs))
        for test_id, failure in results:
            print(f"FAILED {test_id}: {failure}" if failure else f"KILLED {test_id}")
        after = clean_control(clean)
        killed = sum(failure is None for _, failure in results)
        if killed != len(jobs) or len(jobs) < 169 or before != after:
            raise SystemExit(f"Mutation verification failed ({killed}/{len(jobs)} kills)")
        print(f"MUTATIONS PASS {killed}/{len(jobs)}; clean controls passed before and after")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        probe(sys.argv[2])
    else:
        main()
