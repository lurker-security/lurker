import platform
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_smoke import cli_smoke
from lurker_lab.suites.interfaces.cli_smoke import help_commands
import test_workspace as fixtures


class HelpObservationTests(unittest.TestCase):
    def test_command_examples_are_parsed_without_counting_unrelated_prose(self):
        self.assertEqual(help_commands(fixtures.CLI_HELP), sorted(fixtures.CLI_ACTIONS))
        self.assertEqual(help_commands("Core\n  open    Unlock\n  addKey  Add credential"), ["addKey", "open"])
        self.assertEqual(help_commands("The prose mentions create mount unmount encrypt decrypt."), [])


@unittest.skipUnless(platform.system() == "Linux", "native Linux storage inventory is required")
class NativeCliSmokeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable("lurker", fixtures.CLI_STUB)

    def installed(self, case, state):
        case.artifact_sha256 = "3" * 64
        case.add_evidence("native-fixture-installation", {"kind": "tool-protocol-fixture"})
        case.check("installed-artifact-match", True)
        return str(self.binary)

    def execute(self):
        case = self.fixture.case("S01")
        with patch("lurker_lab.suites.linux.linux_smoke.installed_candidate", side_effect=self.installed):
            return case.run(lambda item: cli_smoke(item, self.fixture.inputs, SimpleNamespace(system="Linux"), {}))

    def test_native_help_unknown_exit_and_unchanged_storage_are_all_required(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertEqual(result["steps"][-3]["observed"], 1)
        self.assertEqual(result["steps"][-1]["id"], "storage-unchanged")

    def test_unknown_command_cannot_succeed_and_still_pass(self):
        self.binary.write_text(self.binary.read_text().replace("SystemExit(1)", "SystemExit(0)"))
        result = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unknown-exit"))

    def test_crash_is_not_a_refusal(self):
        self.binary.write_text(self.binary.read_text().replace("SystemExit(1)", "SystemExit(101)"))
        result = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unknown-exit"))

    def test_unrelated_error_is_not_a_refusal(self):
        self.binary.write_text(self.binary.read_text().replace("Unknown action", "Other error"))
        result = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unknown-diagnostic"))

    def test_successful_help_without_the_frozen_commands_stops_before_unknown(self):
        self.binary.write_text(self.binary.read_text().replace("  decrypt ", "unrelated decryption prose"))
        result = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "help-subcommands"))
