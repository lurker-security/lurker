from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_build.common.macos import capabilities


class MacOSProbeTests(unittest.TestCase):
    def test_cli_probe_skips_login_and_approval_checks(self):
        with patch("lurker_build.common.macos.observed_command") as run, \
             patch("lurker_build.common.checks.xcode.inspect_local", return_value={"ready": "yes"}), \
             patch("lurker_build.common.macos.administrator_file", return_value=True):
            records = capabilities(SimpleNamespace(uid=501), "/usr/bin/python3", desktop=False)
        self.assertTrue(records)
        self.assertTrue(all(record["id"].startswith("macos.") for record in records))
        run.assert_not_called()

    def test_console_and_native_runtime_observations(self):
        observations = [(0, "501"), (0, "graphical domain")]
        with patch("lurker_build.common.macos.observed_command", side_effect=observations) as run, \
             patch("lurker_build.common.checks.xcode.inspect_local", return_value={"ready": "yes"}), \
             patch("lurker_build.common.macos.administrator_file", return_value=True):
            records = capabilities(SimpleNamespace(uid=501))
        self.assertTrue(all(record["status"] == "ready" for record in records))
        self.assertEqual(run.call_args_list[-1].args[0], ["/bin/launchctl", "print", "gui/501"])
        self.assertNotIn("graphical domain", str(records))

    def test_selected_xcode_without_working_sdk_blocks_its_capability(self):
        xcode = {"developer": "/Applications/Xcode.app/Contents/Developer", "sdk": "", "compiler": "", "ready": "no"}
        with patch("lurker_build.common.checks.xcode.inspect_local", return_value=xcode), \
             patch("lurker_build.common.macos.observed_command", side_effect=[(0, "501"), (0, "")]), \
             patch("lurker_build.common.macos.administrator_file", return_value=True):
            records = {record["id"]: record for record in capabilities(SimpleNamespace(uid=501))}
        self.assertEqual(records["macos.xcode-tools"]["status"], "blocked")
        self.assertEqual(records["macos.xcode-tools"]["observed"], xcode)
        self.assertEqual(records["desktop.login-session"]["status"], "ready")

    def test_setup_reports_approval_for_the_suite_python_without_blocking_other_work(self):
        python = '/opt/homebrew/bin/python3'
        with (patch('lurker_build.common.macos.observed_command', side_effect=[(0, '501'), (0, ''), (0, '0 1 0')]) as run,
              patch('lurker_build.common.checks.xcode.inspect_local', return_value={'ready': 'yes'}),
              patch('lurker_build.common.macos.administrator_file', return_value=True)):
            records = {item['id']: item for item in capabilities(SimpleNamespace(uid=501), python)}
        session = records['desktop.login-session']
        self.assertEqual(session['status'], 'ready')
        self.assertEqual(session['observed']['approval_python'], python)
        self.assertIs(session['observed']['accessibility_approved'], False)
        self.assertIs(session['observed']['posted_input_approved'], True)
        self.assertIs(session['observed']['input_monitoring_approved'], False)
        args = run.call_args_list[-1].args[0]
        self.assertEqual(args[:-1], [python, '-I', '-S', '-B', '-c'])
        self.assertIn('AXIsProcessTrusted', args[-1])
        self.assertIn('CGPreflightPostEventAccess', args[-1])
        self.assertIn('CGPreflightListenEventAccess', args[-1])
        self.assertNotIn('CGRequest', args[-1])


if __name__ == "__main__":
    unittest.main()
