from dataclasses import replace
import platform
import shutil
import sys
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.dragonfly.dragonfly_smoke import cli_smoke
import test_workspace as fixtures


@unittest.skipUnless(platform.system() == "DragonFly", "native DragonFly storage observation is required")
class NativeDragonFlySmokeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable("lurker", "import sys\nif '--help' in sys.argv: print('lurker create FILE\\nlurker mount FILE\\nlurker unmount FILE\\nlurker encrypt A B\\nlurker decrypt A B');raise SystemExit(0)\nraise SystemExit(17)")
        tools = self.fixture.root / "tools.zip"
        packaged = package_tools(tools)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {"python": sys.executable},
                              tools_archive=tools, tools_sha256=packaged["sha256"])
        self.identity = SimpleNamespace(system="DragonFly", sudo=shutil.which("sudo"))

    def installed(self, case, state):
        case.artifact_sha256 = "3" * 64
        case.add_evidence("native-fixture-installation", {"kind": "tool-protocol-fixture"})
        case.check("installed-artifact-match", True)
        return str(self.binary)

    def execute(self):
        case = self.fixture.case("S01", host="dragonflybsd")
        with patch("lurker_lab.suites.freebsd.freebsd_smoke.installed_candidate", side_effect=self.installed):
            return case.run(lambda current: cli_smoke(current, self.inputs, self.identity, {}))

    def test_native_help_and_unknown_command_leave_native_storage_state_unchanged(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertEqual(result["steps"][1]["id"], "storage-inventory-readable")
        self.assertEqual(result["steps"][-1]["id"], "storage-unchanged")
        self.assertTrue(result["steps"][-1]["observed"])
        [intent] = (self.fixture.root / "work").glob("*/storage-before-native/mounts/intent.json")
        self.assertEqual(read_json(intent)["argv"], [self.identity.sudo, "-n", "/sbin/mount", "-p"])

    def test_successful_unknown_command_cannot_receive_a_passing_smoke_receipt(self):
        self.binary.write_text(self.binary.read_text().replace("SystemExit(17)", "SystemExit(0)"))
        result = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unknown-exit"))

    def test_missing_native_observation_blocks_before_any_product_command(self):
        self.identity.sudo = "/missing/native/sudo"
        result = self.execute()
        self.assertEqual((result["status"], result["reason"]), ("BLOCKED", "setup"))
        self.assertEqual([step["id"] for step in result["steps"]], ["installed-artifact-match"])
