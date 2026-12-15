"""Controls for the read-only Linux UFS2 mount observation."""

from pathlib import Path
import os
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux import linux_ufs2_identity as identity


class LinuxUfs2IdentityTests(unittest.TestCase):
    def setUp(self):
        self.mounted = {
            "source": "/dev/mapper/test-vault", "mountpoint": "/case/mnt", "mount_root": "/",
            "filesystem": "fuse.ufs", "readonly": False, "mount_id": "21",
        }
        self.mapper = {
            "path": "/dev/dm-7", "name": "test-vault", "readonly": False,
            "block_device": 123,
        }

    def test_admits_native_fuse_names_but_rejects_foreign_mounts(self):
        for source in ("/dev/mapper/test-vault", "/dev/dm-7", "fusefs"):
            self.assertEqual(identity.linux_ufs2_mapper_path(self.mounted | {"source": source}, self.mapper),
                             "/dev/mapper/test-vault")
        for changes in ({"source": "/dev/dm-8"}, {"filesystem": "ufs"}, {"mount_root": "/other"},
                        {"readonly": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                identity.linux_ufs2_mapper_path(self.mounted | changes, self.mapper)
        with self.assertRaises(ValueError):
            identity.linux_ufs2_mapper_path(self.mounted, self.mapper | {"name": ".."})

    def test_driver_arguments_bind_to_one_case_mount_and_mapper(self):
        executable = "/admin/fuse-ufs"
        sources = ("/dev/dm-7", "/dev/mapper/test-vault")
        raw = b"/admin/fuse-ufs\x00-o\x00rw,allow_other,fsname=/dev/dm-7\x00/dev/dm-7\x00/case/mnt\x00"
        self.assertTrue(identity.linux_ufs2_driver_arguments(raw, executable, sources, "/case/mnt"))
        for changed in (
            raw.replace(b"fsname=/dev/dm-7", b"fsname=/dev/dm-8"),
            raw.replace(b"/case/mnt", b"/other/mnt"),
            raw.replace(b"rw,allow", b"ro,allow"),
            raw[:-1],
            raw + b"unplanned\x00",
        ):
            self.assertFalse(identity.linux_ufs2_driver_arguments(changed, executable, sources, "/case/mnt"))

    def test_native_probe_requires_ufs2_and_same_mapper(self):
        node = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFBLK | 0o600, st_rdev=123)
        old_node = SimpleNamespace(st_dev=1, st_ino=3, st_mode=node.st_mode, st_rdev=123)
        digest = "a" * 64
        mounted = self.mounted
        mapper = self.mapper
        raw = self.superblock("<")
        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(os, "open", return_value=7),
            patch.object(os, "close") as closed,
            patch.object(os, "fstat", return_value=node),
            patch.object(os, "pread", return_value=raw) as probe,
            patch.object(Path, "lstat", return_value=node) as current,
            patch.object(Path, "resolve", return_value=Path("/dev/dm-7")),
            patch.object(identity, "linux_ufs2_driver", return_value={"process": {"pid": 2}}) as driver,
        ):
            observed = identity.observe_linux_ufs2(mounted, mapper, digest)
            self.assertEqual(observed, identity.decode_ufs2_superblock(raw) | {
                "filesystem": "ufs2", "mount_id": "21", "mapper": "/dev/dm-7", "driver": {"process": {"pid": 2}},
            })
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(probe.call_args.args, (7, 2048, 65536))
            driver.assert_called_once_with(mounted, mapper, "/dev/mapper/test-vault", digest)
            closed.assert_called_once_with(7)
            current.return_value = old_node
            with self.assertRaisesRegex(ValueError, "mapper changed"):
                identity.observe_linux_ufs2(mounted, mapper, digest)

    def test_superblock_identity_is_endian_independent_and_rejects_wrong_geometry(self):
        raw = self.superblock("<")
        self.assertEqual(identity.decode_ufs2_superblock(raw), identity.decode_ufs2_superblock(self.superblock(">")))
        self.assertEqual(identity.decode_ufs2_superblock(raw)["filesystem_id"], "1122334455667788")
        for changes in ((1372, "I", 0x11954), (48, "I", 8192), (144, "2I", 0, 0)):
            bad = bytearray(raw)
            offset, code, *values = changes
            struct.pack_into("<" + code, bad, offset, *values)
            with self.assertRaises(ValueError):
                identity.decode_ufs2_superblock(bytes(bad))

    @staticmethod
    def superblock(endian):
        raw = bytearray(2048)
        struct.pack_into(endian + "4I", raw, 44, 4, 32768, 4096, 8)
        struct.pack_into(endian + "2I", raw, 144, 0x11223344, 0x55667788)
        struct.pack_into(endian + "I", raw, 1372, 0x19540119)
        return bytes(raw)
