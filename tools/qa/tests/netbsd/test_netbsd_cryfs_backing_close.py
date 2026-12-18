from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.common.inventory import Host
from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.netbsd.netbsd_cryfs_backing_close import close_cryfs_backing
from lurker_lab.suites.netbsd.netbsd_ntfs_recipe import netbsd_cryfs_namespace_recipe
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.worker import netbsd_fuse_status, required_capabilities


class NetBSDCryFSBackingCloseTests(unittest.TestCase):
    def setUp(self):
        self.target, self.image = "/work/mnt", "/work/source/image"
        self.case = SimpleNamespace(recipe=netbsd_cryfs_namespace_recipe(), retained=[], work=Path("/work"),
                                    check=Mock(side_effect=self.check), add_evidence=Mock(),
                                    private_terminal_operation=Mock(), cleanup_private_terminal_operation=Mock())
        self.argv = ["/usr/pkg/bin/sudo", "-n", "--", "/usr/pkg/bin/lurker", "unmount", self.target]
        self.cli = SimpleNamespace(last_dispatched="open-write", next_action=2, binding=(self.image, self.target),
                                   state={}, environment={}, inputs={}, command_argv=Mock(return_value=self.argv))
        self.fixture = SimpleNamespace(uncertain=False, mount_guard=MagicMock(),
                                      call=Mock(return_value={"state": {"status": "closed"}}))
        verify = patch("lurker_lab.suites.netbsd.netbsd_cryfs_backing_close.installed_package_unchanged",
                       return_value={"bytes_match": True, "admin_owned": True})
        verify.start()
        self.addCleanup(verify.stop)

    @staticmethod
    def check(name, good, **options):
        if not good:
            raise CaseFailed(name)

    def run_close(self, *, busy, exit_value, status="completed"):
        terminal = {"status": status, "exit": exit_value, "protocol_valid": True, "duration_ms": 5,
                    "diagnostics": {"device-busy": busy}, "argv": self.argv, "published_log": "first-close"}
        self.case.private_terminal_operation.return_value = terminal
        self.case.cleanup_private_terminal_operation.return_value = terminal | {"exit": 0}
        close_cryfs_backing(self.case, self.cli, self.fixture, self.image, self.target)

    def test_first_normal_close_passes_without_recovery(self):
        self.run_close(busy=False, exit_value=0)
        self.case.cleanup_private_terminal_operation.assert_not_called()
        self.assertEqual(self.case.private_terminal_operation.call_args.args[0], "first-backing-close")

    def test_busy_first_close_stays_failed_when_recovery_succeeds(self):
        with self.assertRaisesRegex(CaseFailed, "first-normal-backing-close"):
            self.run_close(busy=True, exit_value=1)
        self.fixture.call.assert_called_once_with("observe-close-write", cleanup=True)
        self.case.add_evidence.assert_any_call("first-backing-close-result", {"exit": 1, "completed": True,
                                                                              "native_busy_diagnostic": True})
        self.case.add_evidence.assert_any_call("backing-close-cleanup-observation", {"attempted": True, "released": True, "exit": 0})

    def test_timeout_or_unrelated_failure_never_retries(self):
        for busy, exit_value, status in ((True, None, "timeout"), (False, 1, "completed")):
            with self.subTest(status=status):
                self.cli.last_dispatched = "open-write"
                with self.assertRaises(CaseFailed):
                    self.run_close(busy=busy, exit_value=exit_value, status=status)
        self.case.cleanup_private_terminal_operation.assert_not_called()

    def test_deferred_fuse_probe_uses_worker_python_without_a_site_override(self):
        host = Host("netbsd", "assigned", {}, {}, 1, ())
        self.assertEqual(required_capabilities(self.case.recipe), {"host.netbsd-fuse"})
        for status in ("ready", "blocked"):
            with self.subTest(status=status), patch("lurker_lab.common.checks.netbsd_fuse_probe.probe") as probe:
                probe.return_value = {"status": status}
                self.assertEqual(netbsd_fuse_status(host, "/chosen/python", {}, self.case.work), status)
                selected, environment, journal = probe.call_args.args
                self.assertEqual(selected.tools, {"python": "/chosen/python"})
                self.assertEqual(host.tools, {})
                self.assertEqual((environment, journal), ({}, self.case.work))

    def test_n04_frozen_assertions_require_cryfs_close_before_backing_close(self):
        recipe = storage_case_recipe("netbsd", "N04")
        self.assertEqual(recipe, self.case.recipe)
        self.assertEqual(required_capabilities(recipe), {"host.netbsd-fuse"})
        assertions = [step["id"] for step in recipe["assertions"]]
        self.assertLess(assertions.index("cryfs-namespace"), assertions.index("cryfs-closed-before-backing"))
        self.assertLess(assertions.index("cryfs-closed-before-backing"), assertions.index("first-normal-backing-close"))
