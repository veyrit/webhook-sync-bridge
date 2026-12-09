"""Offline PEP 517 backend for the pure-Python webhook bridge."""

import base64
import csv
import hashlib
import io
import tomllib
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
STEM = PROJECT["name"].replace("-", "_") + "-" + PROJECT["version"]
DIST_INFO = STEM + ".dist-info"
FILENAME = STEM + "-py3-none-any.whl"


def _metadata():
    core = [
        "Metadata-Version: 2.4",
        "Name: " + PROJECT["name"],
        "Version: " + PROJECT["version"],
        "Summary: " + PROJECT["description"],
        "Requires-Python: " + PROJECT["requires-python"],
        "License-Expression: " + PROJECT["license"],
        "License-File: LICENSE",
        "",
    ]
    entry = PROJECT["scripts"]["webhook-bridge"]
    return {
        "METADATA": "\n".join(core).encode("utf-8"),
        "WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: webhook-sync-bridge\n"
            b"Root-Is-Purelib: true\nTag: py3-none-any\n"
        ),
        "entry_points.txt": f"[console_scripts]\nwebhook-bridge = {entry}\n".encode(),
        "licenses/LICENSE": (ROOT / "LICENSE").read_bytes(),
    }


def get_requires_for_build_wheel(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    dest = Path(metadata_directory) / DIST_INFO
    for name, data in _metadata().items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return DIST_INFO


def _write(archive, name, data):
    info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = ZIP_STORED
    archive.writestr(info, data)


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    members = {
        f"webhook_bridge/{path.name}": path.read_bytes()
        for path in sorted((ROOT / "webhook_bridge").glob("*.py"))
    }
    if metadata_directory is None:
        metadata = _metadata()
    else:
        directory = Path(metadata_directory)
        metadata = {
            path.relative_to(directory).as_posix(): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()
        }
    for name in sorted(metadata):
        members[f"{DIST_INFO}/{name}"] = metadata[name]

    record_path = f"{DIST_INFO}/RECORD"
    record = io.StringIO(newline="")
    rows = csv.writer(record, lineterminator="\n")
    with ZipFile(Path(wheel_directory) / FILENAME, "w") as archive:
        for name, data in members.items():
            _write(archive, name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
            rows.writerow([name, "sha256=" + digest.decode("ascii"), str(len(data))])
        rows.writerow([record_path, "", ""])
        _write(archive, record_path, record.getvalue().encode("utf-8"))
    return FILENAME
