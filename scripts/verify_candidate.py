"""Run the offline candidate checks from a private copy of the build inputs."""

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


def verify(work):
    start = time.monotonic()
    tree = work / "candidate"
    tree.mkdir(mode=0o700)
    for name in ("LICENSE", "pyproject.toml"):
        shutil.copy2(ROOT / name, tree / name)
    for directory in ("webhook_bridge", "scripts", "tests"):
        target = tree / directory
        target.mkdir()
        for source in (ROOT / directory).glob("*.py"):
            shutil.copy2(source, target / source.name)
    env = {
        "PATH": os.defpath, "HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C", "TZ": "UTC",
        "PIP_NO_INDEX": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_PAGER": "cat", "GH_PAGER": "cat",
    }
    unit = run_gate(tree, env, "-m", "unittest", "discover", "-s", "tests", "-t", ".")
    tests = int(match_line(r"^Ran (\d+) tests? in .+$", unit))
    if tests < 327 or unit.splitlines()[-1] != "OK":
        raise RuntimeError("unit suite incomplete")
    mutation_start = time.monotonic()
    mutation = run_gate(tree, env, "scripts/verify_mutations.py")
    mutation_seconds = round(time.monotonic() - mutation_start, 3)
    killed, total = map(int, match_line(
        r"^MUTATIONS PASS (\d+)/(\d+); clean controls passed before and after$", mutation))
    if killed != total or total < 140:
        raise RuntimeError("mutation suite incomplete")
    wheel = run_gate(tree, env, "scripts/verify_wheel.py")
    digest = match_line(r"^WHEEL PASS ([a-f0-9]{64})$", wheel)
    report = {
        "tests": tests, "mutations_killed": killed, "mutations_total": total, "wheel_sha256": digest,
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "mutation_wall_seconds": mutation_seconds,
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
