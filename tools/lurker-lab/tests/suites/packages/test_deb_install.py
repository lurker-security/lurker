from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.packages.deb_install import cycle_deb, decode_operation, restore_deb
import test_workspace as fixtures


class NativePackageLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.case = self.fixture.case("B06")
        self.state = {"candidate": {"sha256": "3" * 64}, "package_transaction": {"id": "4" * 32, "restored": False}}
        self.actions = []
        self.failed_action = None

    def action(self, case, inputs, identity, state, action, cleanup=False):
        # Native stdout protocol fixture. This test never invokes sudo or dpkg.
        self.actions.append((action, cleanup))
        value = {"schema": 1, "transaction": state["package_transaction"]["id"], "action": action,
                 "exit": 17 if action == self.failed_action else 0, "candidate_processes": [],
                 "files": {"bytes_match": True, "admin_owned": True}, "initial_restored": True}
        operation = case.cleanup_operation if cleanup else case.operation
        result = operation("fixture-" + action, [sys.executable, "-c", "import sys;sys.stdout.buffer.write(" + repr(json_bytes(value)) + ")"],
                           self.fixture.root, {"HOME": str(self.fixture.root), "PATH": "/usr/bin:/bin"})
        observed = decode_operation(case, "fixture-" + action, result)
        return result, observed, value["exit"]

    def run_case(self):
        with patch("lurker_lab.suites.packages.deb_install.native_action", side_effect=self.action):
            return self.case.run(lambda case: cycle_deb(case, self.fixture.inputs, SimpleNamespace(), self.state))

    def test_full_cycle_requires_all_observations_and_verifies_restoration(self):
        result = self.run_case()
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertEqual(self.actions, [("probe", False), ("remove", False), ("reinstall", False), ("restore", True)])
        self.assertTrue(self.state["package_transaction"]["restored"])
        self.assertEqual(result["artifact_sha256"], "3" * 64)

    def test_native_remove_failure_stops_assertions_but_attempts_declared_restore(self):
        self.failed_action = "remove"
        result = self.run_case()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]), ("FAIL", "assertion", "clean"))
        self.assertEqual([item["id"] for item in result["steps"]], ["all-live-resources-closed", "candidate-remove-exit"])
        self.assertEqual(result["steps"][-1]["observed"], 17)
        self.assertEqual(self.actions, [("probe", False), ("remove", False), ("restore", True)])

    def test_live_resource_prevents_removal_and_restoration(self):
        self.state["resources"] = [{"kind": "assigned-test-mount", "state": "retained"}]
        result = self.run_case()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "unknown"))
        self.assertEqual(self.actions, [("probe", False)])
        with patch("lurker_lab.suites.packages.deb_install.native_action", side_effect=AssertionError("must not mutate")):
            self.assertFalse(restore_deb(self.case, self.fixture.inputs, SimpleNamespace(), self.state))

    def test_failed_restore_does_not_repeat_the_native_action_or_hide_its_failure(self):
        self.failed_action = "restore"
        result = self.run_case()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "unknown"))
        self.assertEqual(result["steps"][-1]["id"], "initial-installation-restored")
        self.assertFalse(self.state["package_transaction"]["restored"])
        self.assertEqual(self.actions.count(("restore", True)), 1)

    def test_malformed_native_output_is_preserved_but_cannot_supply_observations(self):
        result = self.case.operation("malformed-native", [sys.executable, "-c", "print('not-json')"], self.fixture.root,
                                     {"HOME": str(self.fixture.root), "PATH": "/usr/bin:/bin"})
        observed = decode_operation(self.case, "malformed-native", result)
        self.assertFalse(observed["valid"])
        self.assertEqual(Path(result["log"]).read_text(), "not-json\n")
