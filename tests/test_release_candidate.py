"""Release admission, publication and independent PNG framing checks."""

import binascii
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from scripts import evidence_png as png
from scripts import release_candidate as rc


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(private.cleanup)
        self.work = Path(private.name)
        self.tree = self.work / "sample"
        self.tree.mkdir(mode=0o700)
        self.payloads = {name: name.encode("ascii") for name in rc.PAYLOAD_LIMITS}
        self.entries = {**self.payloads, **rc._metadata(self.payloads)}
        with rc._open_dir(self.tree, None) as fd:
            rc._write_tree(fd, self.entries)
        pins = {
            "BEFORE_PNG_SHA256": rc._digest(self.payloads["before/before.png"]),
            "AFTER_PNG_SHA256": rc._digest(self.payloads["after/after.png"]),
            "MANIFEST_SHA256": rc._digest(self.entries["manifest.json"]),
        }
        # Keep filesystem fault tests independent of running the live demo.
        context = ExitStack()
        self.addCleanup(context.close)
        context.enter_context(patch.multiple(rc, **pins))
        context.enter_context(patch.object(rc, "_payloads", return_value=self.payloads.copy()))

    def test_manifest(self):
        result = rc.verify(self.tree)
        self.assertEqual(result, rc.MANIFEST_SHA256)
        self.assertEqual(rc.verify(self.tree, result), result)

    def test_directory_mode(self):
        (self.tree / "after").chmod(0o750)
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_root_mode(self):
        self.tree.chmod(0o755)
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_file_mode(self):
        (self.tree / "manifest.json").chmod(0o640)
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_single_link(self):
        (self.work / "extra").hardlink_to(self.tree / "before/evidence.json")
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_extra_entry(self):
        (self.tree / ".extra").touch()
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_extra_nested_entry(self):
        (self.tree / "docs/extra").mkdir()
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_missing_entry(self):
        (self.tree / rc.WHEEL).unlink()
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_size_before_read(self):
        path = self.tree / "manifest.json"
        with path.open("ab") as stream:
            stream.truncate(rc.LIMITS["manifest.json"] + 1)
        with rc._open_dir(self.tree, None) as fd, patch.object(os, "read", wraps=os.read) as read:
            with self.assertRaises(rc.BundleError):
                rc._read_file(fd, "manifest.json", rc.LIMITS["manifest.json"])
            read.assert_not_called()

    def test_content_manifest(self):
        (self.tree / rc.WHEEL).write_bytes(b"changed")
        with self.assertRaisesRegex(rc.BundleError, "manifest inventory"):
            rc.verify(self.tree)

    def test_wrong_checksum_index(self):
        path = self.tree / "SHA256SUMS"
        path.write_bytes(path.read_bytes().replace(b"  ", b" "))
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_stale_manifest_pin(self):
        with patch.object(rc, "MANIFEST_SHA256", "1" * 64), self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_stale_png_pin(self):
        for name in ("BEFORE_PNG_SHA256", "AFTER_PNG_SHA256"):
            with self.subTest(name=name), patch.object(rc, name, "1" * 64), self.assertRaises(rc.BundleError):
                rc.verify(self.tree)

    def test_wrong_supplied_digest(self):
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree, "0" * 64)

    def test_symlink_file(self):
        path = self.tree / "before/evidence.json"
        real = self.work / "real"
        path.rename(real)
        path.symlink_to(real)
        with self.assertRaises(OSError):
            rc.verify(self.tree)

    def test_symlink_directory(self):
        real = self.work / "real-docs"
        path = self.tree / "docs"
        path.rename(real)
        path.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            rc.verify(self.tree)

    def test_symlink_parent(self):
        link = self.work / "link"
        link.symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(OSError):
            rc.build(link / "new")
        with self.assertRaises(OSError):
            rc.verify(link / self.tree.name)

    def test_fifo(self):
        path = self.tree / "before/evidence.json"
        path.unlink()
        os.mkfifo(path, 0o600)
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_publish(self):
        out = self.work / "published"
        mask = os.umask(0o002)
        try:
            self.assertEqual(rc.build(out), rc.MANIFEST_SHA256)
        finally:
            os.umask(mask)
        self.assertEqual(rc.verify(out), rc.MANIFEST_SHA256)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        for path in out.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600)
        self.assertEqual(set(self.work.iterdir()), {out, self.tree})

    def test_concurrent_destination(self):
        out = self.work / "out"
        original = rc._publish
        reserved = []

        def reserve_before_rename(parent, stage, name):
            os.mkdir(name, 0o700, dir_fd=parent)
            reserved.append(os.stat(name, dir_fd=parent).st_ino)
            original(parent, stage, name)

        with patch.object(rc, "_publish", side_effect=reserve_before_rename), self.assertRaises(FileExistsError):
            rc.build(out)
        self.assertEqual(out.stat().st_ino, reserved[0])
        self.assertEqual(list(out.iterdir()), [])
        self.assertEqual(set(self.work.iterdir()), {out, self.tree})

    def test_existing_destination(self):
        with self.assertRaises(FileExistsError):
            rc.build(self.tree)
        self.assertEqual(rc.verify(self.tree), rc.MANIFEST_SHA256)

    def test_verify_replaced_root(self):
        def swap_directory(fd, pin=None):
            self.tree.rename(self.work / "displaced")
            self.tree.mkdir(mode=0o700)
            return rc.MANIFEST_SHA256

        with patch.object(rc, "verify_tree", side_effect=swap_directory), self.assertRaises(rc.BundleError):
            rc.verify(self.tree)

    def test_leave_replacement_untouched(self):
        def swap_stage(fd, pin=None):
            stage, = self.work.glob(".bridge-rc-*")
            stage.rename(self.work / "displaced")
            stage.mkdir(mode=0o700)
            (stage / "unrelated").touch()
            return rc.MANIFEST_SHA256

        with patch.object(rc, "verify_tree", side_effect=swap_stage), self.assertRaises(rc.BundleError):
            rc.build(self.work / "out")
        self.assertFalse((self.work / "out").exists())
        self.assertEqual(len(list(self.work.glob(".bridge-rc-*/unrelated"))), 1)

    def test_rollback_failed_verification(self):
        with patch.object(rc, "MANIFEST_SHA256", "0" * 64), self.assertRaises(rc.BundleError):
            rc.build(self.work / "out")
        self.assertEqual(list(self.work.iterdir()), [self.tree])

    def test_noncanonical_manifest(self):
        manifest = self.tree / "manifest.json"
        manifest.write_bytes(manifest.read_bytes().rstrip())
        with self.assertRaises(rc.BundleError):
            rc.verify(self.tree)


class PngTests(unittest.TestCase):
    def test_checksum_vectors(self):
        for raw in (b"", b"123456789", bytes(range(256)) * 40):
            self.assertEqual(png.crc32(raw), binascii.crc32(raw))
            self.assertEqual(png.adler32(raw), zlib.adler32(raw))

    def test_stored_block_boundaries(self):
        for size in (0, 1, 65535, 65536, 131070):
            raw = bytes(i % 255 for i in range(size))
            stream = png.stored_stream(raw)
            self.assertEqual(stream[:2], b"\x78\x01")
            pos = 2
            decoded = bytearray()
            while True:
                final, length, complement = struct.unpack_from("<BHH", stream, pos)
                self.assertIn(final, (0, 1))
                self.assertEqual(length ^ complement, 65535)
                pos += 5
                decoded.extend(stream[pos:pos + length])
                pos += length
                if final:
                    break
            self.assertEqual(decoded, raw)
            self.assertEqual(stream[pos:], struct.pack(">I", zlib.adler32(raw)))
            self.assertEqual(zlib.decompress(stream), raw)

    def test_png_rgb_framing(self):
        card = png.Card()
        card.text(40, 40, "TEST", 3, png.INK)
        image = card.png()
        self.assertEqual(image[:8], b"\x89PNG\r\n\x1a\n")
        chunks = {}
        offset = 8
        while offset < len(image):
            size, tag = struct.unpack_from(">I4s", image, offset)
            data = image[offset + 8:offset + 8 + size]
            crc = struct.unpack_from(">I", image, offset + 8 + size)[0]
            self.assertEqual(crc, binascii.crc32(tag + data))
            chunks[tag] = data
            offset += 12 + size
        self.assertEqual(list(chunks), [b"IHDR", b"IDAT", b"IEND"])
        self.assertEqual(chunks[b"IHDR"], struct.pack(">IIBBBBB", 1000, 750, 8, 2, 0, 0, 0))
        rows = zlib.decompress(chunks[b"IDAT"])
        self.assertEqual(len(rows), 3001 * 750)
        self.assertEqual(set(rows[::3001]), {0})
        self.assertEqual(rows[40 * 3001 + 121:40 * 3001 + 124], png.INK)
