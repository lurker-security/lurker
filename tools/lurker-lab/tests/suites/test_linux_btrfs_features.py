import errno
import os
from pathlib import Path
import platform
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_btrfs_features import ACL, FICLONE, observe_btrfs_features, observe_xfs_features


@unittest.skipUnless(platform.system() == "Linux", "requires Linux filesystem probe APIs")
class BtrfsFeatureControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        self.guard = SimpleNamespace(descriptor=descriptor, check=lambda writable: {"filesystem": "btrfs"},
                                     check_descriptor=lambda fd, writable: os.fstat(fd))
        self.native = {"filesystem": "btrfs", "filesystem_uuid": "test-uuid", "device_id": 1}
        self.unrelated = 65534 if os.getuid() != 65534 else 65533

    def test_clone_and_acl_are_observed_without_leaving_probe_files(self):
        acl_writes = {}

        def clone(target, command, source):
            self.assertEqual(command, FICLONE)
            self.assertEqual((os.fstat(source).st_nlink, os.fstat(target).st_nlink), (1, 1))
            os.pwrite(target, os.pread(source, 128, 0), 0)

        def set_acl(fd, name, value):
            self.assertEqual(name, ACL)
            acl_writes[fd] = value

        with patch("fcntl.ioctl", side_effect=clone), patch("os.setxattr", side_effect=set_acl), \
             patch("os.getxattr", side_effect=lambda fd, name: acl_writes[fd]):
            result = observe_btrfs_features(self.guard, self.native, self.unrelated)
        self.assertEqual({key: row["status"] for key, row in result.items()},
                         {"journal": "inapplicable", "copy-on-write": "supported", "acl": "supported"})
        self.assertTrue(result["copy-on-write"]["independent_write"])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_unsupported_and_unknown_preserve_the_native_error(self):
        with patch("fcntl.ioctl", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")), \
             patch("os.setxattr", side_effect=OSError(errno.EPERM, "permission")):
            result = observe_btrfs_features(self.guard, self.native, self.unrelated)
        self.assertEqual((result["copy-on-write"]["status"], result["copy-on-write"]["errno"]),
                         ("unsupported", errno.EOPNOTSUPP))
        self.assertEqual((result["acl"]["status"], result["acl"]["errno"]), ("unknown", errno.EPERM))
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_failed_probe_releases_both_owned_names(self):
        with patch("os.pwrite", side_effect=OSError(errno.EIO, "write failed")):
            with self.assertRaises(OSError):
                observe_btrfs_features(self.guard, self.native, self.unrelated)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_xfs_log_observation_uses_only_the_bound_native_device(self):
        self.guard.check = lambda writable: {"filesystem": "xfs", "filesystem_device": "253:7"}
        native = {"filesystem": "xfs", "device": "253:7", "filesystem_id": "xfs-test",
                  "log_blocks": 16384, "internal_log": True}
        with patch("fcntl.ioctl", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")), \
             patch("os.setxattr", side_effect=OSError(errno.EPERM, "permission")):
            result = observe_xfs_features(self.guard, native, self.unrelated)
        self.assertEqual(result["journal"], {"status": "supported", "observation": "XFS superblock log geometry",
                                             "internal_log": True, "log_blocks": 16384, "filesystem_uuid": "xfs-test"})
        with self.assertRaisesRegex(ValueError, "original filesystem"):
            observe_xfs_features(self.guard, native | {"device": "253:8"}, self.unrelated)
