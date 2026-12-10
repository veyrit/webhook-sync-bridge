"""Build and verify the closed, reproducible Utility 6 release-candidate bundle."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tempfile
from contextlib import contextmanager


ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import build_wheel, evidence_png


MANIFEST_SHA256 = "49051a66a1c79c4c24683790a75f2d5c4efac74955fbc1109b6473b47cb2f837"
BEFORE_PNG_SHA256 = "b690f40451e31adf445ad7368b38dc58e539c3831f7438dfa09fc9d0cca8ecce"
AFTER_PNG_SHA256 = "30301a3c0258c83d5d5c855f596b769c39917df09fe47221b9be18f21a232c3a"
WHEEL = build_wheel.FILENAME
PAYLOAD_LIMITS = {
    WHEEL: 1024 * 1024, "docs/architecture.svg": 256 * 1024,
    "before/evidence.json": 256 * 1024, "after/evidence.json": 256 * 1024,
    "before/before.png": 2_300_000, "after/after.png": 2_300_000,
}
LIMITS = {**PAYLOAD_LIMITS, "manifest.json": 8192, "SHA256SUMS": 8192}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class BundleError(ValueError):
    """The destination or its contents do not meet the release contract."""


def _json_bytes(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _metadata(payloads):
    files = [{"path": path, "bytes": len(payloads[path]), "sha256": _digest(payloads[path])}
             for path in sorted(PAYLOAD_LIMITS)]
    manifest = _json_bytes({"format_version": 1, "files": files, "project": "webhook-sync-bridge",
                            "version": "1.0.0"})
    hashes = {entry["path"]: entry["sha256"] for entry in files}
    hashes["manifest.json"] = _digest(manifest)
    checksums = "".join(f"{hashes[name]}  {name}\n" for name in sorted(hashes)).encode("ascii")
    return {"manifest.json": manifest, "SHA256SUMS": checksums}


def _payloads():
    from scripts.demo import run_demo

    before, after = run_demo()
    with tempfile.TemporaryDirectory(prefix="bridge-rc-wheel-", dir="/tmp") as work:
        name = build_wheel.build_wheel(work)
        if name != WHEEL:
            raise BundleError("unexpected wheel filename")
        wheel = (Path(work) / name).read_bytes()
    return {
        WHEEL: wheel, "docs/architecture.svg": (ROOT / "docs/architecture.svg").read_bytes(),
        "before/evidence.json": _json_bytes(before), "before/before.png": evidence_png.render("before", before),
        "after/evidence.json": _json_bytes(after), "after/after.png": evidence_png.render("after", after),
    }


@contextmanager
def _open_dir(name, parent):
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _parent(path):
    path = Path(path)
    if not path.name or ".." in path.parts:
        raise BundleError("a destination name without parent traversal is required")
    fd = os.open(path.anchor or ".", DIR_FLAGS)
    try:
        for part in path.parent.parts:
            if part == path.anchor:
                continue
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, path.name
    finally:
        os.close(fd)


def _write_file(parent, name, data):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        os.fchmod(fd, 0o600)
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            if not count:
                raise OSError("short bundle write")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_tree(stage, entries):
    for name in (WHEEL, "manifest.json", "SHA256SUMS"):
        _write_file(stage, name, entries[name])
    for name in ("docs", "before", "after"):
        os.mkdir(name, mode=0o700, dir_fd=stage)
        with _open_dir(name, stage) as child:
            os.fchmod(child, 0o700)
            for path, data in entries.items():
                if path.startswith(name + "/"):
                    _write_file(child, path.split("/")[1], data)
            os.fsync(child)
    os.fsync(stage)


def _read_file(parent, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise BundleError("bundle entries must be owned regular files")
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
            raise BundleError("bundle entries require mode 0600 and one link")
        if info.st_size > limit:
            raise BundleError("bundle entry exceeds its byte limit")
        raw = bytearray()
        while len(raw) <= limit:
            block = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (len(raw) > limit or len(raw) != info.st_size or not os.path.samestat(info, current)
                or current.st_ctime_ns != info.st_ctime_ns):
            raise BundleError("bundle entry changed during verification")
        return bytes(raw)
    finally:
        os.close(fd)


def _inspect_directory(fd, prefix, contents):
    info = os.fstat(fd)
    if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
        raise BundleError("bundle directories require ownership and mode 0700")
    expected = {path[len(prefix):].split("/")[0] for path in LIMITS if path.startswith(prefix)}
    if set(os.listdir(fd)) != expected:
        raise BundleError("unexpected bundle inventory")
    for name in sorted(expected):
        path = prefix + name
        if path in LIMITS:
            contents[path] = _read_file(fd, name, LIMITS[path])
        else:
            with _open_dir(name, fd) as child:
                _inspect_directory(child, path + "/", contents)
    if os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
        raise BundleError("bundle directory changed during verification")


def verify_tree(fd, manifest_sha256=None):
    contents = {}
    _inspect_directory(fd, "", contents)
    for path, expected in (("before/before.png", BEFORE_PNG_SHA256), ("after/after.png", AFTER_PNG_SHA256)):
        if _digest(contents[path]) != expected:
            raise BundleError("evidence PNG digest mismatch")
    metadata = _metadata(contents)
    if contents["manifest.json"] != metadata["manifest.json"]:
        raise BundleError("manifest inventory or content digest mismatch")
    if contents["SHA256SUMS"] != metadata["SHA256SUMS"]:
        raise BundleError("checksum index mismatch")
    digest = _digest(contents["manifest.json"])
    if digest != MANIFEST_SHA256:
        raise BundleError("manifest does not match release pin")
    if manifest_sha256 is not None and digest != manifest_sha256:
        raise BundleError("manifest does not match supplied digest")
    return digest


def _still_named(parent, name, original):
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return os.path.samestat(original, current)


def verify(path, manifest_sha256=None):
    with _parent(path) as (parent, name), _open_dir(name, parent) as directory:
        digest = verify_tree(directory, manifest_sha256)
        if not _still_named(parent, name, os.fstat(directory)):
            raise BundleError("verified directory changed at its destination")
        return digest


def _publish(parent, stage, name):
    # The glibc binding selects the native Linux syscall ABI on x86_64 and aarch64.
    renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    rename_noreplace = 1
    if renameat2(parent, os.fsencode(stage), parent, os.fsencode(name), rename_noreplace) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def build(path):
    with _parent(path) as (parent, name):
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(errno.EEXIST, "release destination already exists")

        stage = ".bridge-rc-" + secrets.token_hex(12)
        os.mkdir(stage, 0o700, dir_fd=parent)
        created = os.stat(stage, dir_fd=parent, follow_symlinks=False)
        published = False
        try:
            with _open_dir(stage, parent) as directory:
                if not os.path.samestat(created, os.fstat(directory)):
                    raise BundleError("staging directory was replaced")
                os.fchmod(directory, 0o700)
                entries = _payloads()
                entries.update(_metadata(entries))
                _write_tree(directory, entries)
                with _open_dir(".", directory) as fresh:
                    digest = verify_tree(fresh)
                if not _still_named(parent, stage, created):
                    raise BundleError("staging directory changed before publication")
                _publish(parent, stage, name)
                published = True
                os.fsync(parent)
            return digest
        finally:
            if not published and _still_named(parent, stage, created):
                shutil.rmtree(stage, dir_fd=parent)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--out")
    action.add_argument("--verify")
    parser.add_argument("--manifest-sha256")
    args = parser.parse_args()
    if args.manifest_sha256 is not None and (not args.verify or not re.fullmatch("[0-9a-f]{64}", args.manifest_sha256)):
        parser.error("--manifest-sha256 requires --verify and a lowercase SHA-256 digest")
    try:
        if args.verify:
            print("RELEASE VERIFIED manifest_sha256=" + verify(args.verify, args.manifest_sha256))
        else:
            print("RELEASE BUILT manifest_sha256=" + build(args.out))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"release-candidate: {exc}\n")


if __name__ == "__main__":
    main()
