import errno
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseBlocked
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.netbsd.netbsd_ntfs_access import ntfs_access
from lurker_lab.suites.netbsd.netbsd_ntfs_case import admit_ntfs
from lurker_lab.suites.netbsd.netbsd_ntfs_recipe import netbsd_ntfs_recipe
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.worker import required_capabilities


class NetBSDNtfsCaseTests(unittest.TestCase):
    def test_only_the_native_ntfs_access_case_uses_the_cgd_fixture(self):
        from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
        self.assertEqual(storage_case_recipe("netbsd", "N03")["id"], "N03")
        with self.assertRaises(ValueError):
            storage_case_recipe("netbsd", "N04")

    def test_n03_binds_the_installed_package_and_fuse_prerequisite(self):
        recipe = netbsd_ntfs_recipe()
        self.assertEqual(storage_case_recipe("netbsd", "N03"), recipe)
        self.assertIn(recipe["operation"], supported_operations("netbsd"))
        self.assertEqual(required_capabilities(recipe), {"host.netbsd-fuse"})
        self.assertIn("/B05/", recipe["requires"][0])
        binary, image, target = "/usr/pkg/bin/lurker", "/work/source/image", "/work/mnt"
        self.assertEqual(storage_cli_command("netbsd", binary, "create", image, target, filesystem="ntfs"),
                         [binary, "create", "--method", "cgd", "--filesystem", "ntfs", image, "--size=512MiB"])
        with self.assertRaisesRegex(ValueError, "unknown installed storage filesystem"):
            storage_cli_command("netbsd", binary, "create", image, target, filesystem="xfs")

    def test_stock_socket_limit_blocks_before_ntfs_fixture_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / "sysctl"
            case = Mock()
            case.retained = []
            case.operation.return_value = {"log": str(log), "status": "completed", "exit": 0}
            case.block.side_effect = CaseBlocked
            with patch("lurker_lab.suites.netbsd.netbsd_ntfs_case.root_path") as root_path:
                root_path.return_value.stat.return_value.st_mode = 0o100755
                log.write_bytes(b"262144\n")
                with self.assertRaises(CaseBlocked):
                    admit_ntfs(case, {})
            case.block.assert_called_once_with("setup", {"capability": "kern.sbmax", "observed_bytes": 262144,
                                                          "minimum_bytes": 4194304})
            case.check.assert_not_called()

    def test_named_acl_and_fixed_mode_have_independent_observations(self):
        guard = Mock(spec=MountGuard)
        guard.check.return_value = {"filesystem": "puffs|perfuse|fuseblk", "mountpoint": "/work/mnt"}
        uid, gid = 1000, 1001
        correct = SimpleNamespace(st_dev=11, st_ino=12, st_uid=uid, st_gid=gid, st_mode=0o100700)
        changed = SimpleNamespace(st_dev=11, st_ino=12, st_uid=uid, st_gid=gid, st_mode=0o100777)
        with (patch("platform.system", return_value="NetBSD"), patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=32767)),
              patch("os.geteuid", return_value=uid), patch("os.getegid", return_value=gid), patch("os.fchmod"),
              patch("os.close"), patch("os.fstat") as observe,
              patch("lurker_lab.suites.netbsd.netbsd_ntfs_access.named_acl_result") as acl,
              patch("lurker_lab.suites.netbsd.netbsd_ntfs_access.PayloadDirectory") as payloads):
            directory = payloads.return_value.__enter__.return_value
            directory._open_regular.return_value = (40, {})
            directory.read.return_value = (b"Lurker NetBSD NTFS access fixture\n", {"sha256": "unchanged"})
            for stats, acl_error, expect_mode, expect_acl in (
                    ([correct] * 3, errno.EOPNOTSUPP, True, True),
                    ([correct, changed, changed], errno.EOPNOTSUPP, False, True),
                    ([correct] * 3, errno.EACCES, True, False),
                    ([correct] * 3, None, True, False)):
                with self.subTest(acl_error=acl_error, mode_matches=expect_mode):
                    observe.side_effect = stats
                    acl.return_value = acl_error
                    result = ntfs_access(guard, uid, gid)
                    self.assertEqual(result["fixed_owner_mode"], expect_mode)
                    self.assertEqual(result["acl_unsupported"], expect_acl)
            acl.assert_called_with(40, 32767)
            directory._open_regular.assert_called_with("ntfs-access.txt", os.O_RDWR)
