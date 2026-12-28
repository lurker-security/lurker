import json
import sys
from types import SimpleNamespace
from unittest.mock import patch
import unittest

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.packages.pkg_install import install_pkg, native_action
import test_workspace as fixtures
from packages import test_deb_install as lifecycle_fixtures
from lurker_lab.suites.packages.pkg_install import cycle_pkg


class NativePkgInstallProtocolTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.transaction = "4" * 32
        self.identity = SimpleNamespace(system="FreeBSD", sudo="/usr/local/bin/sudo")
        self.state = {"artifacts": []}
        self.actions = []
        self.fail_install = False
        self.prepare_timeout = False

    def fake_builder(self, case, inputs, identity, state):
        case.check("native-package-exit", 0)
        case.check("native-package-valid", True)
        candidate = {"path": self.fixture.root / "candidate.pkg", "sha256": "3" * 64, "bytes": 123,
                     "files": {}, "version": "0.1.0", "abi": "FreeBSD:15:amd64", "altabi": "freebsd:15:x86:64",
                     "system": "FreeBSD", "osreldate": "1501000", "dependencies": {}}
        state["candidate"] = candidate
        case.artifact_sha256 = candidate["sha256"]
        return candidate

    def run_install(self):
        case = self.fixture.case("B05")
        operation, cleanup = case.operation, case.cleanup_operation
        def control(label, argv, cwd, environment, *, control_input, **kwargs):
            request = json.loads(control_input)
            action = request["action"]
            self.actions.append(action)
            value = {"schema": 1, "transaction": self.transaction, "action": action}
            if action == "prepare":
                value["ready"] = True
                if self.prepare_timeout:
                    value = {"schema": 1, "ready": False, "timed_out": True,
                             "retained": {"pid": 12345, "signature": "native control start", "argv": ["/usr/local/sbin/pkg"]}}
            else:
                value.update(exit=17 if action == "install" and self.fail_install else 0,
                             files={"bytes_match": True, "admin_owned": True}, initial_restored=True)
            python = [sys.executable, "-I", "-B", "-c", "import sys;sys.stdout.buffer.write(" + repr(json_bytes(value)) + ")"]
            method = cleanup if label == "package-restore" else operation
            return method(label, python, cwd, environment)
        with patch("lurker_build.engine.source_check.source_clean", side_effect=lambda current, inputs: current.check("source-clean", True)), \
             patch("lurker_lab.suites.packages.pkg_install.initial_installation", side_effect=lambda current, inputs: current.check("initial-installation-restorable", True)), \
             patch("lurker_lab.suites.packages.pkg_install.administrator_python", return_value="/usr/local/bin/python3.12"), \
             patch("lurker_build.engine.pkg_build.build_pkg", side_effect=self.fake_builder), \
             patch.object(case, "operation", side_effect=control), patch.object(case, "cleanup_operation", side_effect=control):
            result = case.run(lambda current: install_pkg(current, self.fixture.inputs, self.identity, self.state, self.transaction, {"token": "private control"}))
        return case, result

    def test_installation_transfers_the_admitted_native_package_to_the_final_cycle(self):
        case, result = self.run_install()
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "not-needed"))
        self.assertEqual(self.actions, ["prepare", "install"])
        self.assertFalse(self.state["package_transaction"]["restored"])
        self.assertEqual(self.state["installed"]["path"], "/usr/local/bin/lurker")
        self.assertEqual(self.state["installed"]["layout"], "pkg")
        self.assertEqual(result["artifact_sha256"], "3" * 64)

    def test_native_install_failure_preserves_the_first_failure_and_runs_declared_restore(self):
        self.fail_install = True
        case, result = self.run_install()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "clean"))
        self.assertEqual((result["steps"][-1]["id"], result["steps"][-1]["observed"]), ("candidate-install-exit", 17))
        self.assertEqual(self.actions, ["prepare", "install", "restore"])
        self.assertTrue(self.state["package_transaction"]["restored"])
        self.assertNotIn("installed", self.state)

    def test_retained_preparation_child_blocks_installation_and_cleanup(self):
        self.prepare_timeout = True
        case, result = self.run_install()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]), ("FAIL", "timeout", "unknown"))
        self.assertEqual(self.actions, ["prepare"])
        self.assertEqual(case.retained[0]["pid"], 12345)
        self.assertNotIn("installed", self.state)

    def test_malformed_administrator_result_retains_uncertain_package_ownership(self):
        case = self.fixture.case("B06")
        self.state["package_transaction"] = {"id": self.transaction, "lock": {}, "python": "/usr/local/bin/python3.12", "restored": False}
        operation = case.operation
        def malformed(label, argv, cwd, environment, **kwargs):
            return operation(label, [sys.executable, "-c", "print('not-json')"], cwd, environment)
        with patch.object(case, "operation", side_effect=malformed):
            result, observed, code = native_action(case, self.fixture.inputs, self.identity, self.state, "probe")
        self.assertIsNone(code)
        self.assertFalse(observed["valid"])
        self.assertEqual(case.cleanup, "unknown")
        self.assertEqual(case.retained[0]["kind"], "native-package-state")

    def test_bsd_cycle_uses_the_shared_ordered_assertions_and_native_callback(self):
        fixture = lifecycle_fixtures.NativePackageLifecycleTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with patch("lurker_lab.suites.packages.pkg_install.native_action", side_effect=fixture.action):
            result = fixture.case.run(lambda current: cycle_pkg(current, fixture.fixture.inputs, self.identity, fixture.state))
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertEqual(fixture.actions, [("probe", False), ("remove", False), ("reinstall", False), ("restore", True)])
