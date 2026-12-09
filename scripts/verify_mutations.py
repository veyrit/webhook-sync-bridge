"""Run isolated, assertion-checked mutations between two full clean controls."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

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
    ],
    "cli": [
        ("invalid_policy_abbreviation", "allow_abbrev=False", "allow_abbrev=True"),
        ("sign_body_limit", "args.payload_file, 1_048_576", "args.payload_file, 1_048_577"),
        ("custom_init_time_zero", "if args.now_unix is None else", "if not args.now_unix else"),
        ("ledger_wrong_bridge", "store.verify_ledger(args.db, policy)", "store.verify_ledger(args.db)"),
        ("rejection_exit_and_receipt", '"duplicate_ignored") else 3', '"duplicate_ignored") else 0'),
    ],
}


def copy_tree(source, dest):
    for directory in ("webhook_bridge", "tests"):
        target = dest / directory
        target.mkdir(mode=0o700)
        for file in (source / directory).glob("*.py"):
            shutil.copyfile(file, target / file.name)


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
        "detail": [f"{case}: {trace.splitlines()[-1]}" for case, trace in result.errors],
    }))


def run_tests(tree, test):
    command = [sys.executable, "-I", "-B", __file__, "--probe", test]
    env = {"PATH": os.defpath, "HOME": str(tree), "TMPDIR": str(tree), "GIT_PAGER": "cat",
           "PIP_NO_INDEX": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run(command, cwd=tree, env=env, text=True, capture_output=True,
                            timeout=60, check=True)
    return json.loads(result.stdout)


def clean_control(tree):
    result = run_tests(tree, "all")
    if result["ran"] < 95 or any(result[key] for key in
                                 ("failures", "errors", "skipped", "unexpected", "expected")):
        raise RuntimeError(f"clean control failed: {result}")
    return result["ran"]


def check_case(job):
    clean, module, test, before, after = job
    test_id = f"tests.test_{module}.{module.title()}Tests.test_{test}"
    with tempfile.TemporaryDirectory(dir=clean.parent, prefix="mutant-") as directory:
        tree = Path(directory)
        copy_tree(clean, tree)
        path = tree / "webhook_bridge" / f"{module}.py"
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
        copy_tree(ROOT, clean)
        before = clean_control(clean)
        jobs = [(clean, module, *case) for module, cases in CASES.items() for case in cases]
        with ProcessPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(check_case, jobs))
        for test_id, failure in results:
            print(f"FAILED {test_id}: {failure}" if failure else f"KILLED {test_id}")
        after = clean_control(clean)
        killed = sum(failure is None for _, failure in results)
        if killed != len(jobs) or len(jobs) < 42 or before != after:
            raise SystemExit(f"Mutation verification failed ({killed}/{len(jobs)} kills)")
        print(f"MUTATIONS PASS {killed}/{len(jobs)}; clean controls passed before and after")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        probe(sys.argv[2])
    else:
        main()
