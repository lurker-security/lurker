import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes
from lurker_lab.suites.native_inputs import observe_setup
from lurker_lab.environment.report_runtime import inputs as runtime_inputs
from test_handoff import setup_receipt


class NativeSetupRecheckTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.receipt = setup_receipt()
        self.runtime = {"site": str(self.root / "report-site"), "files": {"report.py": {"sha256": "f" * 64, "mode": 0o644}}}
        self.receipt["prerequisites"] = {"report-runtime": self.runtime}
        self.receipt["toolchains"]["capabilities"] = [{"observed": {"path": "/usr/bin/python", "sha256": "e" * 64}}]
        self.identity = SimpleNamespace(uid=os.getuid(), home=str(self.root), system="Linux", sudo="/usr/bin/sudo", record=lambda: {"host_id": "debian"})
        self.profile = {"sha256": "a" * 64, "manager": "apt"}
        self.host = SimpleNamespace(id="debian")
        self.roots = {"result_root": str(self.root)}
        self.package_version = "1.0"
        self.tool_sha = "e" * 64

    def inspect(self, receipt_override=None, *, runtime_only=False):
        atomic_json(self.root / "latest-setup.json", receipt_override or self.receipt)
        handoff = {"schema": 1, "host": self.host.id, "status": "available", "receipt": self.receipt,
                   "sha256": hashlib.sha256(json_bytes(self.receipt)).hexdigest(), "problem": None}
        adapter = SimpleNamespace(installed=lambda name: self.package_version)
        def observed(path, arguments, environment):
            return {"path": path, "exit": 0, "version": "native tool fixture", "sha256": self.tool_sha}
        with patch("lurker_lab.suites.native_inputs.package_adapter", return_value=adapter), \
             patch("lurker_lab.suites.native_inputs.observe", side_effect=observed), \
             patch("lurker_lab.suites.native_inputs.runtime_inventory", return_value=self.runtime["files"]):
            return observe_setup(handoff, self.host, self.profile, self.identity, self.roots, runtime_only=runtime_only)

    def test_saved_package_recheck_does_not_require_the_original_build_packages(self):
        self.package_version = "2.0"
        self.tool_sha = "0" * 64
        self.assertFalse(self.inspect()["ready"])
        result = self.inspect(runtime_only=True)
        self.assertTrue(result["ready"])
        self.assertFalse(result["tool_ready"]["python"])
        self.assertEqual(result["packages"], {"native-tool": "2.0"})
        self.assertFalse(self.inspect(self.receipt | {"operation": "another apply"}, runtime_only=True)["ready"])

    def test_optional_provider_blocks_leave_an_unchanged_native_setup_ready(self):
        before = os.environ.get("PATH")
        result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertTrue(result["tool_ready"]["python"])
        self.assertEqual(result["packages"], {"native-tool": "1.0"})
        self.assertEqual(result["capabilities"][0]["status"], "blocked")
        self.assertEqual(os.environ.get("PATH"), before)

    def test_replaced_apply_receipt_is_detected_under_the_host_lock(self):
        result = self.inspect(self.receipt | {"operation": "another apply"})
        self.assertFalse(result["ready"])
        self.assertIn("setup.receipt", [row["id"] for row in result["issues"]])

    def test_native_package_and_selected_sdk_drift_are_independent_observations(self):
        self.package_version, self.tool_sha = "2.0", "d" * 64
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertIn("package.native-tool", [row["id"] for row in result["issues"]])
        self.assertIn("sdk.python", [row["id"] for row in result["issues"]])

    def test_fedora_go_notice_changes_block_only_the_dependent_build(self):
        self.host.id = "fedora"
        self.identity.record = lambda: {"host_id": "fedora"}
        self.receipt["host_id"] = "fedora"
        self.receipt["identity"] = self.identity.record()
        self.receipt["toolchains"]["tools"]["go"] = "/usr/bin/go"
        directory = "/usr/share/licenses/golang"
        self.receipt["environment"]["LURKER_GO_LICENSE_DIR"] = directory
        notice = {"path": directory + "/LICENSE", "sha256": "a" * 64}
        observed = {"runtime_license": notice, "native_notices": {"directory": directory, "files": {"LICENSE": notice}}}
        self.receipt["capabilities"].append({"id": "sdk.go-runtime-license", "status": "ready", "observed": observed})
        with patch("lurker_lab.suites.native_inputs.observe_go", return_value=observed):
            result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertEqual(result["capabilities"][-1]["status"], "ready")
        with patch("lurker_lab.suites.native_inputs.observe_go", return_value={"runtime_license": None}):
            result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertEqual(result["capabilities"][-1]["status"], "blocked")
        self.assertEqual(result["capabilities"][-1]["observed"], {"runtime_license": None})
        self.assertEqual(self.receipt["capabilities"][-1]["status"], "ready")

    def macos(self):
        self.host.id = "macos"
        self.identity.system = "Darwin"
        self.identity.record = lambda: {"host_id": "macos"}
        self.receipt["host_id"] = "macos"
        self.receipt["identity"] = self.identity.record()

    def test_private_dmg_runtime_is_bound_to_the_selected_python_and_frozen_inputs(self):
        self.macos()
        packaging = {"site": str(self.root / "dmg-site"), "files": self.runtime["files"], "python": "/usr/bin/python",
                     "context": {"python": {"sha256": self.tool_sha}, "inputs": runtime_inputs("macos-dmg")}}
        self.receipt["prerequisites"]["macos-dmg-runtime"] = packaging
        result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertEqual(result["build_runtimes"], {"macos-dmg": packaging})
        packaging["context"]["python"]["sha256"] = "0" * 64
        result = self.inspect()
        self.assertFalse(result["ready"])
        self.assertEqual(result["build_runtimes"], {})
        self.assertIn("build.macos-dmg-runtime", [row["id"] for row in result["issues"]])

    def test_an_older_setup_without_dmg_dependencies_keeps_source_tools_available(self):
        self.macos()
        result = self.inspect()
        self.assertTrue(result["ready"])
        self.assertEqual(result["build_runtimes"], {})
