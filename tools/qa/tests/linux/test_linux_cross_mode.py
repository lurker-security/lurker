import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.capacity import GIB, case_capacity
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.linux.linux_cross_mode import cross_mode_recipe
from lurker_lab.suites.linux.linux_cross_mode_control import CrossMode, prove_kernel_backing, userspace_directory
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.worker import required_capabilities


class CrossModeTests(unittest.TestCase):
    def test_failed_open_keeps_only_the_exit_mode_and_fixed_terms(self):
        case = CrossMode("lurker", "sudo", "losetup", Path("/case"), Path("/case/tmp"))
        case.run = Mock(return_value=subprocess.CompletedProcess([], 1, b"private name", b"Permission denied"))
        self.assertFalse(case.sequential("privileged"))
        self.assertEqual(case.failed_open, dict(mode="privileged", exit=1, error_terms=["Permission denied"]))
        case.run.assert_called_once_with(case.mount_argv("privileged"))

    def test_capacity_reserves_fixture_space_on_the_assigned_work_filesystem(self):
        with patch("lurker_lab.suites.planning.capacity.allocation_capacity", return_value={"ready": False}) as measure:
            record = case_capacity({"result_root": "/reports"}, "/assigned/work",
                                   {"HOME": "/qa", "TMPDIR": "/tmp"}, "archlinux", cross_mode_recipe("archlinux"))
        self.assertEqual(measure.call_args.args[0]["work"], ("/assigned/work", GIB))
        self.assertTrue(record["admission_enforced"])
        self.assertFalse(record["ready"])

    def test_session_root_matches_the_installed_cli_in_both_layouts(self):
        with patch.object(Path, "exists", return_value=True):
            self.assertEqual(userspace_directory(), Path("/run/lurker-run") / str(os.getuid()) / "userspace")
        with patch.object(Path, "exists", return_value=False):
            self.assertEqual(userspace_directory(), Path("/tmp/lurker") / str(os.getuid()) / "lurker-run/userspace")

    def test_login_mode_binds_a_nested_native_raw_mount_inside_its_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup", root, runtime)
            case.source.touch()
            source = case.source.stat()
            case.claim = (source.st_dev, source.st_ino)
            session = runtime / "lurker-run/userspace" / "volume-control"
            session.mkdir(parents=True)
            mount = case.mounts["unprivileged"]
            (session / "session.json").write_text(json.dumps({
                "source": str(case.source), "source_device": source.st_dev, "source_inode": source.st_ino,
                "mountpoint": str(mount), "filesystem_mount_id": 287, "raw_mount_id": 245,
            }))
            mounted = (287, "0:74", "fuse.lurker-fs", "lurker-fs", ["rw"])
            raw = (245, "0:64", "fuse.veracrypt", "veracrypt", ["rw"])
            self.enterContext(patch("lurker_lab.suites.linux.linux_cross_mode_control.userspace_directory",
                                    return_value=session.parent))
            with patch.object(case, "loop_records", return_value=[]), \
                 patch("lurker_lab.suites.linux.linux_cross_mode_control.mount_at", return_value=mounted), \
                 patch("lurker_lab.suites.linux.linux_cross_mode_control.mounts") as mounts:
                mounts.return_value = [(session / "raw" / ".veracrypt_aux_mnt1", raw)]
                self.assertEqual(case.identify("unprivileged"), (287, 245, *case.claim))
                mounts.return_value = [(session / "raw-foreign" / ".veracrypt_aux_mnt1", raw)]
                with self.assertRaisesRegex(ValueError, "do not identify"):
                    case.identify("unprivileged")

    def test_native_mapper_slave_must_back_the_exact_source_device_and_inode(self):
        source = SimpleNamespace(st_dev=os.makedev(8, 1), st_ino=396)
        mount = (9, "253:7", "ext4", "/dev/mapper/lurker-test", ["rw"])
        loop = {"name": "/dev/loop12", "back-ino": 396, "back-maj:min": "8:1", "offset": 0, "ro": False}
        with patch.object(Path, "resolve", return_value=Path("/dev/dm-7")), \
             patch.object(Path, "read_text", return_value="253:7\n"), \
             patch.object(Path, "iterdir", return_value=iter((Path("/sys/class/block/dm-7/slaves/loop12"),))):
            self.assertEqual(prove_kernel_backing(source, mount, [loop]), ("253:7", "/dev/loop12", "8:1", 396))
        for change in ({"back-ino": 397}, {"back-maj:min": "8:2"}, {"name": "/dev/loop11"}):
            with self.subTest(change=change), \
                 patch.object(Path, "resolve", return_value=Path("/dev/dm-7")), \
                 patch.object(Path, "read_text", return_value="253:7\n"), \
                 patch.object(Path, "iterdir", return_value=iter((Path("/sys/class/block/dm-7/slaves/loop12"),))):
                with self.assertRaisesRegex(ValueError, "does not back"):
                    prove_kernel_backing(source, mount, [loop | change])

    def test_new_pilot_uses_the_standard_installed_package_dependency(self):
        registry = supported_operations("archlinux")
        catalog, rows = development_catalog(["archlinux"], "1" * 64, registry, suite="linux-cross-mode")
        self.assertEqual(catalog["kind"], "cross-mode-pilot")
        case, = [row for row in rows if row["id"] == "L02"]
        self.assertEqual(case["requires"][0].split("/")[:2], ["archlinux", "B05"])
        self.assertIn("login-user-reopen-and-read", case["assertions"])
        recipe = catalog["recipes"][case["recipe_sha256"]]
        self.assertEqual(recipe["operation"], "linux-cross-mode")
        self.assertEqual(required_capabilities(recipe),
                         {"host.linux-filesystem", "fuse.device-access", "kernel.module.fuse", "kernel.module.dm_crypt"})
        with self.assertRaisesRegex(ValueError, "linux-cross-mode"):
            development_catalog(["archlinux"], "1" * 64, registry - {"linux-cross-mode"}, suite="linux-cross-mode")

    def test_race_requires_one_matching_live_mount_and_no_signal_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup", root, root / "runtime")
            for losing_status, expected in ((1, "privileged"), (-9, None), (0, None)):
                with self.subTest(losing_status=losing_status):
                    first = Mock(**{"poll.return_value": None, "wait.return_value": 0})
                    second = Mock(**{"poll.return_value": None, "wait.return_value": losing_status})
                    with patch("lurker_lab.suites.linux.linux_cross_mode_control.subprocess.Popen", side_effect=[first, second]) as start, \
                         patch("lurker_lab.suites.linux.linux_cross_mode_control.mount_at",
                               side_effect=lambda path: (9, "253:1", "ext4", "/dev/mapper/lurker-test", ["rw"])
                               if path == case.mounts["privileged"] else None):
                        self.assertEqual(case.race(), expected)
                        self.assertEqual(case.race_outcome["exits"], {"privileged": 0, "unprivileged": losing_status})
                    privileged, login = [call.args[0] for call in start.call_args_list]
                    self.assertEqual(privileged[:3], [case.sudo, "-n", "--"])
                    self.assertEqual(privileged[3:7], login[:4])
                    self.assertEqual(login[:4], [case.binary, "mount", "--method", "veracrypt"])

    def test_native_command_timeout_retains_the_fixture(self):
        case = CrossMode("/usr/lib/lurker/bin/lurker", "/usr/bin/sudo", "/usr/bin/losetup",
                         Path("/private-test"), Path("/private-test/runtime"))
        with patch("lurker_lab.suites.linux.linux_cross_mode_control.subprocess.run",
                   side_effect=subprocess.TimeoutExpired(["operation"], 120)):
            with self.assertRaises(subprocess.TimeoutExpired):
                case.run(["operation"])
        self.assertFalse(case.safe_fixture_cleanup())


if __name__ == "__main__":
    unittest.main()
