"""Private desktop command controls; these do not test installed Lurker."""

import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.desktop.x11_input_process import X11InputProcess


class PrivateX11InputProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.tool = self.root / 'xdotool'
        self.window = {'found': True, 'visible': True, 'completed': True, 'pid': os.getpid(),
                       'window': '0x100001', 'width': 640, 'height': 480}
        self.environment = {'PATH': '/usr/bin:/bin', 'DISPLAY': ':231',
                            'XAUTHORITY': str(self.root / 'Xauthority')}
        self.secret = b'Private-desktop-command-3174912!'

    def launch(self, code, request=None):
        self.tool.write_text('#!' + sys.executable + '\n' + code + '\n')
        self.tool.chmod(0o700)
        child = X11InputProcess({'path': str(self.tool), 'sha256': sha256_file(self.tool)}, self.window,
                                request or {'action': 'text', 'text': self.secret},
                                cwd=self.root, environment=self.environment)

        def drain():
            until = time.monotonic() + 5
            while not child.pump(0.05):
                if time.monotonic() >= until:
                    child.process.terminate()  # Only this inert control executable.
                    child.process.wait(timeout=5)
                    break
        self.addCleanup(drain)
        return child

    def assert_private(self, result):
        value = json.dumps(result).encode()
        self.assertNotIn(self.secret, value)
        self.assertNotIn(self.secret.hex().encode(), value)
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(self.secret, path.read_bytes())
                self.assertNotIn(self.secret.hex().encode(), path.read_bytes())

    def test_quiet_command_receives_private_stdin_after_its_birth_is_recorded(self):
        child = self.launch('import sys\nraise SystemExit(0 if sys.stdin.buffer.read() else 9)')
        identity = child.identity
        self.assertEqual(identity['pid'], child.process.pid)
        self.assertTrue(identity['signature'])
        identity['signature'] = 'replaced caller copy'
        result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['input_complete'],
                          result['output_eof'], result['retained']), ('passed', 'ok', 0, True, True, False))
        self.assertEqual(result['process']['pid'], child.process.pid)
        self.assertTrue(result['process']['signature'])
        self.assertNotEqual(result['process']['signature'], identity['signature'])
        self.assert_private(result)

    def test_native_secret_echo_is_discarded_and_cannot_pass(self):
        child = self.launch('import os,sys\nvalue=sys.stdin.buffer.read()\nos.write(1,value);os.write(2,value.hex().encode())')
        result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['retained']),
                         ('failed', 'input-command-output', 0, False))
        self.assertEqual(result['output_bytes'], len(self.secret) * 3)
        self.assert_private(result)

    def test_timeout_retains_original_handle_and_late_output_cannot_rewrite_first_result(self):
        child = self.launch('import os,sys,time\nvalue=sys.stdin.buffer.read()\ntime.sleep(1.7)\nos.write(1,value)')
        first = child.observe(1)
        self.assertEqual((first['status'], first['reason'], first['retained'], first['output_bytes']),
                         ('failed', 'input-deadline', True, 0))
        self.assertIsNone(child.process.poll())
        frozen = json.dumps(first, sort_keys=True)
        until = time.monotonic() + 5
        while not child.pump(0.05):
            self.assertLess(time.monotonic(), until)
        self.assertEqual(child.process.returncode, 0)
        self.assertEqual(json.dumps(child.observe(5), sort_keys=True), frozen)
        first['process']['pid'] = -1
        self.assertEqual(child.observe(5)['process']['pid'], child.process.pid)
        self.assert_private(child.observe(5))

    def test_nonzero_quiet_exit_does_not_prove_input_delivery(self):
        result = self.launch('raise SystemExit(7)', {'action': 'focus'}).observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['retained']),
                         ('failed', 'input-command-exit', 7, False))

    def test_no_text_command_can_complete_without_a_stdin_pipe(self):
        result = self.launch('raise SystemExit(0)', {'action': 'focus'}).observe(5)
        self.assertEqual((result['status'], result['input_complete'], result['output_eof']), ('passed', True, True))

    def test_even_a_command_without_text_waits_for_owner_observation(self):
        child = self.launch('from pathlib import Path\nPath("executed").touch()', {'action': 'focus'})
        self.assertTrue(child.identity['signature'])
        for _ in range(5):
            self.assertFalse(child.pump(0.02))
        self.assertFalse((self.root / 'executed').exists())
        self.assertEqual(child.observe(5)['status'], 'passed')
        self.assertTrue((self.root / 'executed').is_file())

    def test_owner_refusal_withholds_the_command_and_private_input(self):
        child = self.launch('from pathlib import Path\nPath("executed").touch()')
        child.refuse()
        result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['retained'], result['input_complete']),
                         ('failed', 'input-owner-refused', 125, False, False))
        self.assertFalse((self.root / 'executed').exists())
        self.assert_private(result)

    def test_unrecorded_birth_never_releases_the_command_or_private_input(self):
        marker = self.root / 'executed'
        with patch('lurker_lab.suites.desktop.x11_input_process.process_identity', return_value=None):
            child = self.launch('from pathlib import Path\nPath("executed").touch()')
        result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['input_complete'], result['retained']),
                         ('failed', 'input-process-birth-unavailable', False, False))
        self.assertEqual(result['exit'], 125)
        self.assertFalse(marker.exists())
        self.assert_private(result)

    def test_changed_tool_is_rejected_before_launch(self):
        self.tool.write_text('changed native tool')
        with patch('lurker_lab.suites.desktop.x11_input_process.subprocess.Popen') as launch:
            with self.assertRaisesRegex(ValueError, 'tool changed'):
                X11InputProcess({'path': str(self.tool), 'sha256': '0' * 64}, self.window,
                                {'action': 'focus'}, cwd=self.root, environment=self.environment)
            launch.assert_not_called()

    def test_birth_observer_timeout_preserves_the_original_gated_child(self):
        with patch('lurker_lab.suites.desktop.x11_input_process.process_identity',
                   side_effect=subprocess.TimeoutExpired('native process observer', 10)):
            child = self.launch('from pathlib import Path\nPath("executed").touch()')
        result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['retained'], result['input_complete']),
                         ('failed', 'input-launch-unproven', 125, False, False))
        self.assertEqual(result['process']['pid'], child.process.pid)
        self.assertFalse((self.root / 'executed').exists())
        self.assert_private(result)

    def test_changed_tool_at_the_execution_gate_never_receives_private_input(self):
        with patch('lurker_lab.suites.desktop.x11_input_process.sha256_file') as checked:
            # The first digest is checked before launch; only the second check
            # simulates a changed executable while the original child is gated.
            checked.side_effect = lambda path: sha256_file(path) if checked.call_count == 1 else '0' * 64
            child = self.launch('from pathlib import Path\nPath("executed").touch()')
            result = child.observe(5)
        self.assertEqual((result['status'], result['reason'], result['exit'], result['retained'], result['input_complete']),
                         ('failed', 'input-tool-changed', 125, False, False))
        self.assertFalse((self.root / 'executed').exists())
        self.assert_private(result)

    def test_unselected_environment_is_rejected_before_launch(self):
        self.tool.write_text('native tool')
        with patch('lurker_lab.suites.desktop.x11_input_process.subprocess.Popen') as launch:
            with self.assertRaisesRegex(ValueError, 'private display environment'):
                X11InputProcess({'path': str(self.tool), 'sha256': sha256_file(self.tool)}, self.window,
                                {'action': 'focus'}, cwd=self.root, environment=self.environment | {'LD_PRELOAD': '/tmp/other'})
            launch.assert_not_called()

    def test_fixed_size_text_can_match_a_tool_version_in_the_search_path(self):
        self.environment['PATH'] += ':/opt/jdk-25.0.5/bin'
        child = self.launch('import sys\nassert sys.stdin.buffer.read() == b"0.5"',
                            {'action': 'text', 'text': b'0.5'})
        result = child.observe(5)
        self.assertEqual((result['status'], result['input_complete'], result['exit']), ('passed', True, 0))

    def test_a_private_credential_in_the_search_path_is_still_refused(self):
        self.environment['PATH'] += ':/opt/' + self.secret.decode()
        with patch('lurker_lab.suites.desktop.x11_input_process.subprocess.Popen') as launch:
            with self.assertRaisesRegex(ValueError, 'occurs in public launch inputs'):
                self.launch('raise SystemExit(0)')
            launch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
