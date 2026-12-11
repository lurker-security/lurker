from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.environment.macos import capabilities


class MacOSProbeTests(unittest.TestCase):
    def test_console_and_native_runtime_observations(self):
        observations = [(0, "501"), (0, "graphical domain")]
        with patch("lurker_lab.environment.macos.observed_command", side_effect=observations) as run, \
             patch("lurker_lab.environment.xcode_bootstrap.inspect_local", return_value={"ready": "yes"}), \
             patch("lurker_lab.environment.macos.administrator_file", return_value=True):
            records = capabilities(SimpleNamespace(uid=501))
        self.assertTrue(all(record["status"] == "ready" for record in records))
        self.assertEqual(run.call_args_list[-1].args[0], ["/bin/launchctl", "print", "gui/501"])
        self.assertNotIn("graphical domain", str(records))

    def test_selected_xcode_without_working_sdk_blocks_its_capability(self):
        xcode = {"developer": "/Applications/Xcode.app/Contents/Developer", "sdk": "", "compiler": "", "ready": "no"}
        with patch("lurker_lab.environment.xcode_bootstrap.inspect_local", return_value=xcode), \
             patch("lurker_lab.environment.macos.observed_command", side_effect=[(0, "501"), (0, "")]), \
             patch("lurker_lab.environment.macos.administrator_file", return_value=True):
            records = {record["id"]: record for record in capabilities(SimpleNamespace(uid=501))}
        self.assertEqual(records["macos.xcode-tools"]["status"], "blocked")
        self.assertEqual(records["macos.xcode-tools"]["observed"], xcode)
        self.assertEqual(records["desktop.login-session"]["status"], "ready")


if __name__ == "__main__":
    unittest.main()
