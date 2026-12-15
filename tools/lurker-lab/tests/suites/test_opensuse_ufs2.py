import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.opensuse_ufs2 import verify_leap_rpm, verify_ufs_drivers


class OpenSuseUfs2Inputs(unittest.TestCase):
    def setUp(self):
        self.case = Mock(retained=[])
        self.case.block.side_effect = RuntimeError("blocked")
        self.identity = SimpleNamespace(
            host_id="opensuse", system="Linux", distribution="opensuse-leap",
            arch="x86_64", release="test-default",
        )
        self.module = {
            "id": "kernel.module.ufs", "status": "ready", "observed": {
                "filename": "/usr/lib/modules/test-default/kernel/fs/ufs/ufs.ko.zst",
                "vermagic": "test-default SMP", "srcversion": "source-version", "sha256": "a" * 64,
                "loaded": False, "modinfo": "/sbin/modinfo",
            },
        }
        self.driver = {
            "role": "linux-ufs2", "path": "/usr/local/bin/fuse-ufs",
            "artifact": "b" * 64, "sha256": "c" * 64, "manifest": "/example/.installation.json",
        }
        self.providers = {
            "kernel.module.ufs": self.module["observed"],
            "host.linux-ufs2": {"installation": self.driver},
        }

    def test_checks_module_bytes_and_corrected_driver_against_setup(self):
        live = deepcopy(self.module)
        live["observed"].update(loaded=True, loaded_srcversion="source-version")
        with patch("lurker_lab.suites.linux.opensuse_ufs2.module", return_value=live) as observe, patch(
            "lurker_lab.suites.linux.opensuse_ufs2.observe_installation", return_value=self.driver
        ):
            self.assertEqual(verify_ufs_drivers(self.case, self.identity, self.providers), "c" * 64)
            observe.assert_called_once_with("ufs", self.identity.release, Path("/sbin/modinfo"))
        self.assertEqual(
            [call.args for call in self.case.check.call_args_list],
            [("ufs-module-cohort-match", True), ("corrected-ufs2-driver-match", True)],
        )

    def test_changed_module_or_driver_is_a_setup_block(self):
        changed = deepcopy(self.module)
        changed["observed"]["sha256"] = "d" * 64
        for live, driver, blocked in (
            (changed, self.driver, "kernel.module.ufs"),
            (self.module, self.driver | {"artifact": "e" * 64}, "host.linux-ufs2"),
        ):
            self.case.reset_mock()
            with self.subTest(capability=blocked), patch(
                "lurker_lab.suites.linux.opensuse_ufs2.module", return_value=live,
            ), patch("lurker_lab.suites.linux.opensuse_ufs2.observe_installation", return_value=driver):
                with self.assertRaisesRegex(RuntimeError, "blocked"):
                    verify_ufs_drivers(self.case, self.identity, self.providers)
            self.assertEqual(self.case.block.call_args.args[1]["capability"], blocked)

    def test_missing_native_module_blocks_without_touching_the_host(self):
        del self.providers["kernel.module.ufs"]
        with patch("lurker_lab.suites.linux.opensuse_ufs2.module") as observe:
            with self.assertRaisesRegex(RuntimeError, "blocked"):
                verify_ufs_drivers(self.case, self.identity, self.providers)
        observe.assert_not_called()
        self.assertEqual(self.case.block.call_args.args[1]["capability"], "kernel.module.ufs")

    def test_checks_active_native_transaction_for_audited_leap_candidate(self):
        candidate = {
            "distribution": "opensuse-leap", "architecture": "x86_64", "version": "0.1.0",
            "sha256": "f" * 64, "files": {},
        }
        state = {
            "candidate": candidate | {"observation": candidate | {"valid": True}},
            "installed": {"sha256": candidate["sha256"], "files": candidate["files"]},
            "package_transaction": {"kind": "rpm", "restored": False},
        }
        operation = {"argv": [], "exit": 0, "duration_ms": 1, "published_log": "", "status": "completed"}
        observed = {
            "stage": "installed", "initial_restored": False,
            "files": {"bytes_match": True, "admin_owned": True},
        }
        with patch("lurker_lab.suites.linux.opensuse_ufs2.native_action", return_value=(operation, observed, 0)) as action:
            verify_leap_rpm(self.case, None, self.identity, state)
            action.assert_called_once_with(self.case, None, self.identity, state, "probe")
            self.assertEqual(self.case.check.call_args.args, ("leap-rpm-installed", True))
            self.assertEqual(self.case.artifact_sha256, candidate["sha256"])

            state["candidate"]["observation"]["distribution"] = "fedora"
            verify_leap_rpm(self.case, None, self.identity, state)
            self.assertEqual(self.case.check.call_args.args, ("leap-rpm-installed", False))
            self.assertEqual(action.call_count, 1)

    def test_saved_candidate_requires_the_native_rpm_probe(self):
        candidate = {
            "distribution": "opensuse-leap", "architecture": "x86_64", "version": "0.1.0",
            "sha256": "f" * 64, "files": {},
        }
        state = {
            "candidate": candidate,
            "installed": {"sha256": candidate["sha256"], "files": candidate["files"]},
            "package_transaction": {"kind": "rpm", "restored": False},
        }
        operation = {"argv": [], "exit": 0, "duration_ms": 1, "published_log": "", "status": "completed"}
        observed = {
            "stage": "installed", "initial_restored": False,
            "files": {"bytes_match": True, "admin_owned": True},
        }
        with patch("lurker_lab.suites.linux.opensuse_ufs2.native_action", return_value=(operation, observed, 0)) as action:
            verify_leap_rpm(self.case, None, self.identity, state)
            action.assert_called_once_with(self.case, None, self.identity, state, "probe")
            self.assertEqual(self.case.check.call_args.args, ("leap-rpm-installed", True))

            observed["files"]["bytes_match"] = False
            verify_leap_rpm(self.case, None, self.identity, state)
            self.assertEqual(self.case.check.call_args.args, ("leap-rpm-installed", False))
