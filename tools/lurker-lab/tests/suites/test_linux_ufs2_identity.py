"""Controls for the read-only Linux UFS2 mount observation."""

from pathlib import Path
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites import linux_ufs2_identity as identity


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
        run = "subprocess.run"
        digest = "a" * 64
        mounted = self.mounted
        mapper = self.mapper
        expected_probe = b"DEVNAME=/dev/dm-7\nVERSION=2\nTYPE=ufs\n"
        with (
            patch.object(os, "geteuid", return_value=0),
            patch.object(os, "stat", return_value=node) as probe_stat,
            patch.object(Path, "resolve", return_value=Path("/dev/dm-7")),
            patch.object(Path, "is_file", return_value=True),
            patch.object(identity, "root_path", return_value=Path("/usr/bin/blkid")),
            patch(run, return_value=SimpleNamespace(stdout=expected_probe)) as probe,
            patch.object(identity, "linux_ufs2_driver", return_value={"process": {"pid": 2}}) as driver,
        ):
            observed = identity.observe_linux_ufs2(mounted, mapper, digest)
            self.assertEqual(observed, {"filesystem": "ufs2", "mount_id": "21", "mapper": "/dev/dm-7",
                                        "driver": {"process": {"pid": 2}}})
            self.assertEqual(probe.call_args.args[0][-2:], ["--", "/dev/dm-7"])
            driver.assert_called_once_with(mounted, mapper, "/dev/mapper/test-vault", digest)
            probe.return_value.stdout = expected_probe.replace(b"VERSION=2", b"VERSION=1")
            with self.assertRaisesRegex(ValueError, "does not contain a UFS2 filesystem"):
                identity.observe_linux_ufs2(mounted, mapper, digest)
            probe.return_value.stdout = expected_probe
            probe_stat.side_effect = [node, old_node]
            with self.assertRaisesRegex(ValueError, "mapper changed"):
                identity.observe_linux_ufs2(mounted, mapper, digest)
