"""Run the offline candidate checks from a private copy of the build inputs."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def run_gate(tree, environment, *arguments):
    command = [sys.executable, "-I", "-B", *arguments]
    result = subprocess.run(command, cwd=tree, env=environment, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    if result.returncode:
        raise RuntimeError(f"gate failed ({' '.join(arguments)}, exit {result.returncode})")
    return result.stdout


def match_line(pattern, output):
    matches = re.findall(pattern, output, flags=re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("missing or ambiguous gate metric")
    return matches[0]


def copy_inputs(source, tree):
    """Copy the release gate inputs, without VCS state, secrets or build artifacts."""
    files = ["LICENSE", "pyproject.toml", "README.md", "docs/CLAIMS.md", "docs/architecture.svg"]
    for pattern in ("webhook_bridge/*.py", "scripts/*.py", "tests/*.py", "examples/*.json"):
        files.extend(p.relative_to(source) for p in sorted(source.glob(pattern)))
    for name in files:
        target = tree / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / name, target)


def verify(work):
    start = time.monotonic()
    tree = work / "candidate"
    tree.mkdir(mode=0o700)
    copy_inputs(ROOT, tree)
    env = {
        "PATH": os.defpath, "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C", "TZ": "UTC",
        "PIP_NO_INDEX": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_PAGER": "cat", "GH_PAGER": "cat",
    }
    wall = {}

    def timed(name, *args):
        begin = time.monotonic()
        output = run_gate(tree, env, *args)
        wall[name] = round(time.monotonic() - begin, 3)
        return output

    unit = timed("unittest", "-m", "unittest", "discover", "-s", "tests", "-t", ".")
    tests = int(match_line(r"^Ran (\d+) tests? in .+$", unit))
    if tests < 360 or unit.splitlines()[-1] != "OK":
        raise RuntimeError("unit suite incomplete")
    mutation = timed("mutations", "scripts/verify_mutations.py")
    killed, total = map(int, match_line(
        r"^MUTATIONS PASS (\d+)/(\d+); clean controls passed before and after$", mutation))
    if killed != total or total < 158:
        raise RuntimeError("mutation suite incomplete")
    wheel = timed("wheel", "scripts/verify_wheel.py")
    digest = match_line(r"^WHEEL PASS ([a-f0-9]{64})$", wheel)
    stress = timed("stress", "scripts/verify_stress.py")
    count, oracle, outputs = match_line(
        r"^STRESS PASS events=(\d+) seed=20261210 oracle_sha256=([a-f0-9]{64}) outputs_sha256=([a-f0-9]{64})$", stress)
    if int(count) < 5000:
        raise RuntimeError("stress workload incomplete")
    arch = timed("architecture", "scripts/architecture.py", "--check")
    match_line(r"^ARCHITECTURE PASS$", arch)
    bundle = work / "rc"
    built = timed("release_build", "scripts/release_candidate.py", "--out", str(bundle))
    manifest = match_line(r"^RELEASE BUILT manifest_sha256=([a-f0-9]{64})$", built)
    checked = timed("release_verify", "scripts/release_candidate.py", "--verify", str(bundle),
                    "--manifest-sha256", manifest)
    if match_line(r"^RELEASE VERIFIED manifest_sha256=([a-f0-9]{64})$", checked) != manifest:
        raise RuntimeError("release manifest mismatch")

    def file_digest(name):
        return hashlib.sha256((bundle / name).read_bytes()).hexdigest()

    if file_digest("webhook_sync_bridge-1.0.0-py3-none-any.whl") != digest:
        raise RuntimeError("published wheel differs from verified wheel")
    report = {
        "tests": tests, "mutations_killed": killed, "mutations_total": total, "wheel_sha256": digest,
        "stress_events": int(count), "seed": 20261210, "oracle_sha256": oracle, "outputs_sha256": outputs,
        "manifest_sha256": manifest, "before_png_sha256": file_digest("before/before.png"),
        "after_png_sha256": file_digest("after/after.png"), "architecture_sha256": file_digest("docs/architecture.svg"),
        "before_evidence_sha256": file_digest("before/evidence.json"),
        "after_evidence_sha256": file_digest("after/evidence.json"), "sums_sha256": file_digest("SHA256SUMS"),
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "stage_wall_seconds": wall, "mutation_wall_seconds": wall["mutations"],
        "gate_wall_seconds": round(time.monotonic() - start, 3),
    }
    staging = work / "candidate.json.tmp"
    with staging.open("x", encoding="ascii") as stream:
        json.dump(report, stream, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    report_path = work / "candidate.json"
    staging.replace(report_path)
    print(report_path.read_text("ascii"), end="")


def main():
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13):
        sys.exit("Candidate verification requires CPython 3.13")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bridge-candidate-") as tmp:
        verify(Path(tmp))
    print("CANDIDATE GATES PASS")


if __name__ == "__main__":
    main()
