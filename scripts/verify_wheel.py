"""Exercise the PEP 517 hooks, verify the wheel, and run its installed CLI offline."""

import base64
import configparser
import csv
import hashlib
import hmac
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import venv
from contextlib import contextmanager
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
STEM = "webhook_sync_bridge-1.0.0"
INFO = STEM + ".dist-info/"
FILENAME = STEM + "-py3-none-any.whl"
MODULES = ("__init__", "__main__", "policy", "auth", "payload", "store", "cli", "poll")
PACKAGE_FILES = {"webhook_bridge/" + name + ".py" for name in MODULES}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def run(command, cwd, env, rc=0, **kwargs):
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, **kwargs)
    if result.returncode != rc:
        raise RuntimeError(
            f"{Path(command[0]).name} exited {result.returncode} (expected {rc}): "
            + result.stderr.decode("utf-8", errors="replace")[:1000]
        )
    return result.stdout


BUILD = """
import sys
from pathlib import Path
sys.path.insert(0, str(Path('scripts').resolve()))
import build_wheel as backend
if backend.get_requires_for_build_wheel() != []:
    raise RuntimeError('non-empty build dependencies')
wheel_directory, mode = sys.argv[1:]
metadata = None
if mode == 'prepared':
    prepared = Path('metadata')
    name = backend.prepare_metadata_for_build_wheel(prepared)
    metadata = prepared / name
print(backend.build_wheel(wheel_directory, metadata_directory=metadata))
"""


def build_in_copy(work, mode, timezone, mask, env):
    tree = work / mode
    tree.mkdir(mode=0o700)
    for name in ("pyproject.toml", "LICENSE", "scripts/build_wheel.py", *sorted(PACKAGE_FILES)):
        path = tree / name
        path.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, path)
        path.chmod(0o666 & ~mask)
    output = tree / "wheels"
    output.mkdir()
    actual = run(
        [sys.executable, "-I", "-B", "-c", BUILD, str(output), mode],
        tree, dict(env, TZ=timezone), umask=mask,
    )
    require(actual == (FILENAME + "\n").encode(), "unexpected PEP 517 wheel filename")
    return output / FILENAME


def inspect_wheel(wheel):
    expected = PACKAGE_FILES | {INFO + name for name in (
        "WHEEL", "METADATA", "licenses/LICENSE", "entry_points.txt", "RECORD",
    )}
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        require(len(names) == len(expected) and set(names) == expected, "wheel inventory")
        require(names[-1] == INFO + "RECORD", "RECORD must be last")
        require(not archive.comment and archive.testzip() is None, "ZIP comment or CRC")
        for info in archive.infolist():
            require(
                info.date_time == (1980, 1, 1, 0, 0, 0) and info.compress_type == ZIP_STORED
                and info.create_system == 3 and info.external_attr == 0o100644 << 16
                and not info.extra and not info.comment, "ZIP metadata: " + info.filename,
            )
        record = list(csv.reader(io.StringIO(archive.read(names[-1]).decode("utf-8"))))
        require(len(record) == len(names), "RECORD length")
        require(record[-1] == [names[-1], "", ""], "RECORD self-entry")
        require(sorted(row[0] for row in record) == sorted(names), "RECORD coverage")
        for name, digest, size in record[:-1]:
            data = archive.read(name)
            encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii")
            require(digest == "sha256=" + encoded.rstrip("=") and size == str(len(data)),
                    "RECORD checksum/size: " + name)
        for name in sorted(PACKAGE_FILES):
            require(archive.read(name) == (ROOT / name).read_bytes(), "module contents: " + name)
        require(archive.read(INFO + "licenses/LICENSE") == (ROOT / "LICENSE").read_bytes(),
                "wheel license bytes")
        metadata = BytesParser().parsebytes(archive.read(INFO + "METADATA"))
        for key, value in {
            "Name": "webhook-sync-bridge", "Version": "1.0.0", "Requires-Python": ">=3.13,<3.14",
            "Summary": "Idempotent multi-source API sync and cryptographic webhook reliability bridge",
            "Metadata-Version": "2.4", "License-Expression": "MIT", "License-File": "LICENSE",
        }.items():
            require(metadata.get_all(key) == [value], "core metadata: " + key)
        require("Requires-Dist" not in metadata, "runtime dependencies")
        tags = BytesParser().parsebytes(archive.read(INFO + "WHEEL"))
        for key, value in {"Wheel-Version": "1.0", "Root-Is-Purelib": "true", "Tag": "py3-none-any"}.items():
            require(tags.get_all(key) == [value], "wheel metadata: " + key)
        entry = configparser.ConfigParser()
        entry.read_string(archive.read(INFO + "entry_points.txt").decode("utf-8"))
        require(entry.sections() == ["console_scripts"]
                and dict(entry["console_scripts"]) == {"webhook-bridge": "webhook_bridge.cli:main"},
                "console entry point")


def install(wheel, work, env):
    venv_dir = work / "venv"
    venv.EnvBuilder(with_pip=False).create(venv_dir)
    interpreter = venv_dir / "bin/python"
    purelib = Path(run([
        interpreter, "-I", "-B", "-c",
        "import sysconfig; print(sysconfig.get_path('purelib'))",
    ], work, env).decode().strip())
    require(purelib.is_relative_to(venv_dir), "purelib outside venv")
    with ZipFile(wheel) as archive:
        archive.extractall(purelib)
    origin = run([
        interpreter, "-I", "-B", "-c",
        "import pathlib, webhook_bridge.cli; print(pathlib.Path(webhook_bridge.cli.__file__).resolve())",
    ], work, env).decode().strip()
    require(Path(origin) == purelib / "webhook_bridge/cli.py", "CLI did not import from installed wheel")
    wrapper = venv_dir / "bin/webhook-bridge"
    wrapper.write_text(f"#!{interpreter} -IB\nfrom webhook_bridge.cli import main\nraise SystemExit(main())\n")
    wrapper.chmod(0o755)
    return [wrapper]


def poll_header(secret, domain, *fields):
    pieces = [domain, b"api", b"fetch", b"101", *fields]
    framed = b"".join(struct.pack(">I", len(value)) + value for value in pieces)
    return "t=101,kid=fetch,v1=" + hmac.digest(secret, framed, "sha256").hex()


@contextmanager
def upstream(secret, event):
    """An HTTP peer with independent framing for both signed directions."""
    requests = []
    pages = {
        "/updates": ("", "p:1", True, dict(event, idempotency_key="late", source_sequence=1)),
        "/updates?cursor=p%3A1": ("p:1", "p:2", False, dict(event, idempotency_key="fresh", source_sequence=3)),
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            expected = poll_header(secret, b"webhook-bridge:v1:poll-req", self.path.encode("ascii"))
            if (self.request_version != "HTTP/1.1" or self.path not in pages
                    or not hmac.compare_digest(self.headers.get("X-Bridge-Signature", ""), expected)):
                self.send_error(403)
                return
            cursor, following, more, item = pages[self.path]
            raw = canonical({"events": [item], "has_more": more, "next_cursor": following}).encode("ascii")
            signature = poll_header(secret, b"webhook-bridge:v1:poll-resp", cursor.encode("ascii"), raw)
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Source-Signature", signature)
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/updates"
        finally:
            server.shutdown()
            thread.join()
    require(requests == list(pages), "signed cursor request sequence")


def exercise(command, work, env, keys):
    work.mkdir(mode=0o700)

    def cli(name, *args, rc=0):
        raw = run([*command, name, *args], work, env, rc)
        obj = json.loads(raw)
        require(isinstance(obj, dict) and raw == (canonical(obj) + "\n").encode("ascii"),
                name + " emitted noncanonical output")
        receipts.append(obj)
        return obj

    def ring(retire):
        entries = [
            {"key_id": kid, "status": "retiring" if retire and kid == "older" else "active",
             "secret_hex": value.hex()} for kid, value in keys.items()
        ]
        (work / "ring").write_text(canonical({"format_version": 1, "sources": {"alpha": entries}}))

    def sign(kid):
        obj = cli("sign-webhook", "--secrets-file", "ring", "--source", "alpha", "--key-id", kid,
                  "--timestamp", "100", "--payload-file", "body")
        body = (work / "body").read_bytes()
        parts = (b"webhook-bridge:v1:sig", b"alpha", kid.encode(), b"100", body)
        message = b"".join(struct.pack(">I", len(part)) + part for part in parts)
        mac = hmac.digest(keys[kid], message, "sha256").hex()
        require(obj == {"header": f"t=100,kid={kid},v1={mac}", "key_id": kid, "source_id": "alpha",
                        "timestamp": 100, "raw_body_sha256": hashlib.sha256(body).hexdigest()},
                "signature receipt")
        return obj["header"]

    def ingest(header, decision, reason, rc=0):
        obj = cli("ingest-webhook", "--policy", "policy", "--db", "db", "--secrets-file", "ring",
                  "--source", "alpha", "--signature", header, "--payload-file", "body",
                  "--now-unix", "101", rc=rc)
        require((obj["decision"], obj["reason_code"]) == (decision, reason), "unexpected decision")
        return obj

    receipts = []
    policy = {"format_version": 1, "bridge_id": "wheel", "max_body_bytes": 4096,
              "sources": [{"source_id": "alpha", "max_skew_seconds": 10,
                           "allowed_event_types": ["update"], "allowed_entity_types": ["item"]}]}
    (work / "policy").write_text(canonical(policy))
    (work / "ring").touch(mode=0o600)
    ring(False)
    validated = cli("validate-policy", "--policy", "policy")
    digest = hashlib.sha256(canonical(policy).encode("ascii")).hexdigest()
    require(validated == {"bridge_id": "wheel", "max_body_bytes": 4096,
                          "policy_sha256": digest, "sources": 1}, "validation receipt")
    initialized = cli("init-db", "--policy", "policy", "--db", "db", "--now-unix", "99")
    require(initialized == {"bridge_id": "wheel", "policy_sha256": digest, "schema_version": 1},
            "initialization receipt")
    body = {"idempotency_key": "a", "event_type": "update", "entity_type": "item", "entity_id": "one",
            "source_sequence": 1, "occurred_at_unix": 90, "data": {"value": "2.30"}}
    path = work / "body"
    path.write_text(canonical(body))
    ingest(sign("current"), "admitted", "ACCEPTED")
    path.write_text(json.dumps(body, indent=2))
    ingest(sign("current"), "duplicate_ignored", "DUPLICATE_IDEMPOTENT_REPLAY")
    body["source_sequence"] = 2
    path.write_text(canonical(body))
    ingest(sign("current"), "conflict_rejected", "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT", 3)
    body["idempotency_key"] = "b"
    path.write_text(canonical(body))
    older = sign("older")
    ring(True)
    ingest(older, "admitted", "ACCEPTED")
    bad = older[:-1] + ("0" if older[-1] != "0" else "1")
    last = ingest(bad, "auth_denied", "SIGNATURE_INVALID", 3)
    report = cli("verify-ledger", "--db", "db", "--policy", "policy")
    require(report["head_chain_sha256"] == last["chain_sha256"]
            and report["audit_records"] == 5 and report["inbox_events"] == 2
            and report["duplicate_replays"] == 1, "ledger reconciliation")
    # Fixed five-attempt fixture. The audit hashes cover payloads and decisions,
    # so newly generated keys on a different host produce the same public evidence.
    require(report["head_chain_sha256"] ==
            "686d6a42d4a5fb6c59b860216397aa1712a5b936f6cc00c07ba08938f99c710d",
            "fixture audit chain head")
    report_digest = hashlib.sha256(canonical(report).encode("ascii")).hexdigest()
    require(report_digest == "67fb57dc847ea3ccb6163e748db58f5a4644f7862414cb8e4fdd20ddff3819e5",
            "fixture canonical ledger report")
    poll_secret = os.urandom(32)
    policy["sources"].append(dict(policy["sources"][0], source_id="api", ordering_namespace="alpha",
                                  poll={"max_page_bytes": 4096, "max_events_per_page": 4,
                                        "max_pages_per_run": 2, "timeout_ms": 3000}))
    (work / "policy").write_text(canonical(policy))
    ring_path = work / "ring"
    expanded_ring = json.loads(ring_path.read_text())
    expanded_ring["sources"]["api"] = [{"key_id": "fetch", "status": "active",
                                         "secret_hex": poll_secret.hex()}]
    ring_path.write_text(canonical(expanded_ring))
    with upstream(poll_secret, body) as url:
        polled = cli("poll-sync", "--policy", "policy", "--db", "db", "--secrets-file", "ring",
                     "--source", "api", "--endpoint-url", url, "--now-unix", "101")
    report = cli("verify-ledger", "--db", "db", "--policy", "policy")
    require(polled == {"admitted_pending": 1, "admitted_superseded": 1, "cursor_after": "p:2",
                       "cursor_before": None, "duplicates_ignored": 0, "pages_committed": 2,
                       "head_chain_sha256": report["head_chain_sha256"], "reason_code": "OK",
                       "source_id": "api", "status": "ok", "truncated_by_page_limit": False},
            "checkpointed poll receipt")
    require(report["source_cursors"] == {"api": "p:2"} and report["pending_events"] == 3
            and report["superseded_events"] == 1 and report["tracked_entities"] == 1
            and report["audit_records"] == 7 and report["inbox_events"] == 4,
            "shared namespace reconciliation after polling")
    return receipts


def main():
    with tempfile.TemporaryDirectory(prefix="bridge-wheel-", dir="/tmp") as tmp:
        work = Path(tmp)
        env = {"PATH": os.defpath, "HOME": tmp, "TMPDIR": tmp, "LC_ALL": "C", "TZ": "UTC",
               "PIP_NO_INDEX": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
               "GIT_PAGER": "cat"}
        prepared = build_in_copy(work, "prepared", "UTC", 0o022, env)
        direct = build_in_copy(work, "direct", "Pacific/Honolulu", 0o002, env)
        wheel_data = prepared.read_bytes()
        require(wheel_data == direct.read_bytes(), "prepared and direct wheel bytes differ")
        inspect_wheel(prepared)
        installed = install(prepared, work, env)
        source = [sys.executable, "-I", "-B", "-c",
                  "import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
                  "runpy.run_module('webhook_bridge',run_name='__main__')", str(work / "prepared")]
        keys = {kid: os.urandom(32) for kid in ("current", "older")}
        source_run = exercise(source, work / "source-run", env, keys)
        installed_run = exercise(installed, work / "installed-run", env, keys)
        require(source_run == installed_run, "source and installed CLI receipts differ")
        wheel_digest = hashlib.sha256(wheel_data).hexdigest()
        require(wheel_digest == "5a145c1a7669f64faaa7b8d6cba50768c40f150d1074837dcc439ec68f8a91bd",
                "Step 2 wheel digest")
        print("WHEEL PASS", wheel_digest)


if __name__ == "__main__":
    main()
