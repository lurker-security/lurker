"""Check the sealed FreeBSD APFS import inputs before native execution."""

import errno
import hashlib
import json
from pathlib import Path
import runpy
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


scripts = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(scripts / "src/lurker_lab/suites/native"))
suite = runpy.run_path(str(scripts / "src/lurker_lab/suites/native/freebsd_filesystem_imports.py"))


class FreeBSDReaderInputs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.image = root / "fixture.img"
        self.receipt = root / "receipt.json"
        self.header = bytearray(4096)
        struct.pack_into("<4sIQ", self.header, 32, b"NXSB", 4096, 1)
        self.image.write_bytes(self.header)
        self.digest = hashlib.sha256(self.header).hexdigest()
        self.record = {
            "schema": 1, "filesystem": "APFS", "encrypted": False, "detached": True,
            "native_layout": {"readonly": True},
            "export": {"bytes": 4096, "block_bytes": 4096, "blocks": 1, "sha256": self.digest},
            "payload": {"bitcoin.pdf": {"bytes": 12, "sha256": "a" * 64},
                        "page.txt": {"bytes": 10, "sha256": "b" * 64}},
        }
        self.receipt.write_text(json.dumps(self.record))

    def open_fixture(self, image=None):
        return suite["open_sealed_apfs"](image or self.image, self.receipt)

    def test_exact_bytes_are_returned_on_the_original_descriptor(self):
        stream, digest, expected = self.open_fixture()
        with stream:
            self.assertEqual(stream.read(), self.header)
        self.assertEqual(digest, self.digest)
        self.assertEqual(expected, self.record["payload"])

    def test_modified_content_after_the_header_is_refused(self):
        self.header[-1] = 1
        self.image.write_bytes(self.header)
        with self.assertRaisesRegex(ValueError, "bytes do not match"):
            self.open_fixture()

    def test_unrecorded_geometry_and_indirect_file_are_refused(self):
        self.record["export"]["blocks"] = 2
        self.receipt.write_text(json.dumps(self.record))
        with self.assertRaisesRegex(ValueError, "extent must match"):
            self.open_fixture()
        alias = self.image.parent / "alias.img"
        alias.symlink_to(self.image)
        with self.assertRaises(OSError):
            self.open_fixture(alias)

    def test_write_probe_requires_the_native_read_only_error(self):
        probe = suite["require_refused_write"]
        with patch("os.open", side_effect=OSError(errno.EROFS, "read-only filesystem")):
            self.assertEqual(probe(self.image.parent), {"status": "refused", "errno": "EROFS"})
        with patch("os.open", side_effect=OSError(errno.EACCES, "permission denied")):
            with self.assertRaises(PermissionError):
                probe(self.image.parent)
        with self.assertRaisesRegex(RuntimeError, "allowed file creation"):
            probe(self.image.parent)

    def test_provider_must_be_new_and_match_the_native_backing_inode(self):
        auxiliary = "/tmp/.veracrypt_aux_mnt33"
        listing = (f"Volume: {self.image}\nVirtual Device: /dev/md33\n"
                   f"Lurker Auxiliary Directory: {auxiliary}\n")
        files = {
            "/dev/md33": SimpleNamespace(st_mode=stat.S_IFCHR),
            auxiliary: SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0),
            auxiliary + "/volume": SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0,
                                                   st_dev=69, st_ino=315, st_size=8192),
        }
        observations = {
            ("/sbin/mount", "-p"): f"private {auxiliary} fusefs rw 0 0",
            ("/sbin/geom", "md", "list", "md33"): "Geom name: md33\nProviders:\n1. Name: md33\n"
                                                   "type: vnode\naccess: read-write\nlength: 8192\nident: MD-DEV69-INO315\n",
        }

        def native(command):
            return observations[tuple(command)]

        with patch.object(Path, "lstat", lambda path: files[str(path)]):
            check = suite["verified_apfs_target"]
            self.assertEqual(check(native, listing, self.image, [], 4096), "/dev/md33")
            with self.assertRaisesRegex(RuntimeError, "not a new native MD"):
                check(native, listing, self.image, ["md33"], 4096)
            files[auxiliary + "/volume"].st_ino = 999
            with self.assertRaisesRegex(RuntimeError, "kernel identity or extent"):
                check(native, listing, self.image, [], 4096)
