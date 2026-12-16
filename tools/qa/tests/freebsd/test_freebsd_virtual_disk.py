"""Exercise the FreeBSD CAM disk guard without touching storage devices."""

from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import guardian_file_request
from lurker_lab.suites.freebsd import freebsd_virtual_disk as disk


class PrivateDiskTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.directory = Path(stack.enter_context(TemporaryDirectory()))
        self.image = self.directory / "disk.img"
        self.size = 514 * 1024**2
        self.claim = {"owner": {}, "transaction": "b" * 32, "filesystem": "ufs2"}
        self.identity = {"source": "/dev/da7p1", "parent": "/dev/da7", "pass_node": "/dev/pass7"}
        self.probe = {"CTL": "/usr/sbin/ctladm", "native_output": Mock(return_value=b""),
                      "MIN_BYTES": {"ufs2": 512 * 1024**2}, "verify_backing": Mock(),
                      "backing_identity": Mock(return_value=(3, 4, "uuid")),
                      "observe": Mock(return_value=self.identity)}
        self.idle = stack.enter_context(patch.object(disk, "idle_ctl", return_value="0"))
        self.guard = stack.enter_context(patch.object(disk, "guard_owner"))
        self.users = stack.enter_context(patch.object(disk, "freebsd_fstat_empty"))
        stack.enter_context(patch.object(disk, "require_released_native_sessions"))
        stack.enter_context(patch.object(disk, "root_path", side_effect=lambda path, **kw: Path(path)))
        stack.enter_context(patch("lurker_lab.suites.linux.linux_guard.root_path"))
        stack.enter_context(patch.object(disk.os, "statvfs", return_value=SimpleNamespace(f_bavail=self.size, f_frsize=1)))
        stack.enter_context(patch.object(disk.os.path, "lexists", side_effect=lambda p: str(p) == "/dev/cam/ctl"))
        self.mkimg = stack.enter_context(patch.object(disk.subprocess, "run"))

    def prepare(self):
        return disk.prepare_disk(self.directory, self.claim, self.probe)

    def retire(self):
        disk.retire_disk(self.directory, self.claim, self.probe, Mock())

    def test_attach_and_detach_only_one_original_file_and_local_port(self):
        record = self.prepare()
        self.assertEqual(record["partition"], self.identity)
        assignment = record["assignment"]
        self.assertEqual(assignment["kind"], "virtual-disk")
        self.assertEqual(assignment["bytes"], self.size)
        self.assertEqual(self.mkimg.call_args.args[0], ["/usr/bin/mkimg", "--capacity", str(self.size),
                                                       "-s", "gpt", "-p", "freebsd-ufs::536870912:1048576"])
        self.assertEqual(self.mkimg.call_args.kwargs["stdout"].name, str(self.image))
        self.retire()
        ctl = self.probe["CTL"]
        self.assertEqual([op for op in self.probe["native_output"].call_args_list if op.args[0] == ctl],
                         [call(ctl, "create", "-b", "block", "-l", "0", "-B", "512", "-o", "file=" + str(self.image),
                               "-S", assignment["serial"], "-d", assignment["backing"]["lunid"]),
                          call(ctl, "port", "-p", "0", "-o", "on"), call(ctl, "port", "-p", "0", "-o", "off"),
                          call(ctl, "remove", "-b", "block", "-l", "0")])
        self.assertFalse(self.image.exists())

    def test_short_capacity_and_existing_target_block_before_mutation(self):
        with patch.object(disk.os, "statvfs", return_value=SimpleNamespace(f_bavail=1, f_frsize=4096)):
            self.assertEqual(self.prepare(), {"status": "blocked", "path": str(self.directory),
                                              "required_bytes": self.size, "available_bytes": 4096})
        self.idle.side_effect = ValueError("previous LUN")
        self.assertEqual(self.prepare()["status"], "blocked")
        self.mkimg.assert_not_called()
        self.probe["native_output"].assert_not_called()

    def test_new_owner_busy_or_replaced_disk_prevents_port_shutdown(self):
        self.prepare()
        self.probe["native_output"].reset_mock()
        for guard in (self.guard, self.users, self.probe["observe"]):
            with self.subTest(guard=guard), self.assertRaises(ValueError):
                guard.side_effect = ValueError("identity or references changed")
                self.retire()
            guard.side_effect = None
        self.probe["observe"].return_value = self.identity | {"source": "/dev/da8p1"}
        with self.assertRaises(ValueError):
            self.retire()
        self.probe["native_output"].assert_not_called()
        self.assertTrue(self.image.exists())

    def test_lun_change_after_offline_prevents_removal(self):
        self.prepare()
        read = self.probe["native_output"]
        read.reset_mock()
        self.probe["verify_backing"].side_effect = ValueError("new LUN")
        with self.assertRaisesRegex(ValueError, "new LUN"):
            self.retire()
        self.assertEqual([op.args[1] for op in read.call_args_list if op.args[0] == self.probe["CTL"]], ["port"])
        self.assertTrue(self.image.exists())

    def test_private_disk_actions_reject_any_site_assignment(self):
        request = self.claim | {"backend": "geli", "product_commit": "1" * 40, "tools_sha256": "2" * 64,
                                "cli_sha256": "3" * 64, "guardian_sha256": None, "tools": "archive", "pdf": "pdf"}
        for action in ("prepare-disk", "retire-disk"):
            with self.assertRaisesRegex(ValueError, "site assignment"):
                guardian_file_request(request | {"action": action, "assignments": [{"kind": "guest-disk"}]})
