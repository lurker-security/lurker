import errno
import mmap
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.mounted_identity import MountGuard
from lurker_lab.suites.netbsd_cryfs_mapping import netbsd_cryfs_mapping


class NetBSDCryFSMappingTests(unittest.TestCase):
    def test_ordinary_io_and_unsupported_mapping_are_separate_observations(self):
        guard = Mock(spec=MountGuard)
        guard.check.return_value = {"filesystem": "puffs", "mountpoint": "/private/cryfs"}
        payloads = MagicMock()
        directory = payloads.return_value.__enter__.return_value
        directory._open_regular.return_value = (40, {})
        identity = {"sha256": "unchanged", "bytes": mmap.PAGESIZE}
        directory.create.return_value = identity
        original = (b"Lurker NetBSD CryFS ordinary I/O\n" * mmap.PAGESIZE)[:mmap.PAGESIZE]
        directory.read.side_effect = [(original, identity), (original + b"verified private append\n", identity)]
        with (patch("platform.system", return_value="NetBSD"),
              patch("lurker_lab.suites.netbsd_cryfs_mapping.PayloadDirectory", payloads),
              patch("os.close") as close,
              patch("mmap.mmap", side_effect=OSError(errno.EOPNOTSUPP, "mapping unsupported")) as mapping):
            result = netbsd_cryfs_mapping(guard)
        self.assertTrue(result["ordinary_io"])
        self.assertTrue(result["shared_writable_mapping_unsupported"])
        self.assertFalse(result["wal_credit"])
        self.assertEqual(result["errno"], errno.EOPNOTSUPP)
        mapping.assert_called_once_with(40, mmap.PAGESIZE, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        close.assert_called_once_with(40)
        directory.append.assert_called_once_with("shared-write-mapping.bin", b"verified private append\n", identity)

    def test_unrelated_file_permission_error_is_not_the_mapping_limit(self):
        guard = Mock(spec=MountGuard)
        guard.check.return_value = {"filesystem": "puffs", "mountpoint": "/private/cryfs"}
        payloads = MagicMock()
        payloads.return_value.__enter__.return_value._open_regular.return_value = (40, {})
        with (patch("platform.system", return_value="NetBSD"),
              patch("lurker_lab.suites.netbsd_cryfs_mapping.PayloadDirectory", payloads),
              patch("os.close") as close, patch("mmap.mmap", side_effect=OSError(errno.EACCES, "permission denied"))):
            with self.assertRaises(OSError) as failed:
                netbsd_cryfs_mapping(guard)
        self.assertEqual(failed.exception.errno, errno.EACCES)
        close.assert_called_once_with(40)
