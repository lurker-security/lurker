import json
import os
from pathlib import Path
import pty
import sys
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_terminal import observe_private_terminal, validate_private_terminal


SECRET = b'Private-isolated-credential-847183'
HIDDEN = """import os,signal,sys,termios,time
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty.fileno());flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty.fileno(),termios.TCSANOW,flags)
"""


class IsolatedTerminalControls(unittest.TestCase):
    def run_control(self, code, *, prompts=(b'Passphrase: ',), seconds=5, diagnostics=None):
        credentials = [SECRET] * len(prompts)
        diagnostics = {} if diagnostics is None else diagnostics
        validate_private_terminal(prompts, credentials, diagnostics, seconds)
        child, master = pty.fork()
        if child == 0:
            os.execve(sys.executable, [sys.executable, '-I', '-S', '-B', '-c', code], dict(os.environ))
        emitted = []
        try:
            result = observe_private_terminal(master, child, prompts, credentials, diagnostics, seconds,
                lambda name, value: emitted.append((name, json.dumps(value, sort_keys=True))))
        finally:
            os.close(master)
        self.assertEqual([name for name, _ in emitted], ['observation', 'terminal'])
        self.assertEqual(json.loads(emitted[0][1]), result['observation'])
        self.assertEqual(json.loads(emitted[1][1]), result['terminal'])
        self.assertNotIn(SECRET.decode(), repr(emitted))
        self.assertNotIn('output_sha256', result['observation'])
        with self.assertRaises(ChildProcessError):
            os.waitpid(child, os.WNOHANG)
        return result

    def test_hidden_two_prompt_exchange_emits_only_predefined_receipts(self):
        result = self.run_control(HIDDEN + """tty.write(b'Passphrase: ');first=tty.readline()
tty.write(b'\\nConfirm passphrase: ');second=tty.readline()
tty.write(b'\\ncompleted-private-control\\n')
raise SystemExit(0 if first==second and len(first)>16 else 9)
""", prompts=(b'Passphrase: ', b'Confirm passphrase: '), diagnostics={'completed': 'completed-private-control', 'absent': 'absent'})
        self.assertEqual((result['observation']['protocol_valid'], result['observation']['exit'],
                          result['observation']['prompts']), (True, 0, 2))
        self.assertEqual(result['observation']['diagnostics'], {'completed': True, 'absent': False})
        self.assertEqual(result['terminal']['exit'], 0)

    def test_exposed_credential_is_withheld_even_when_split_between_reads(self):
        result = self.run_control(HIDDEN + """tty.write(b'Passphrase: ');value=tty.readline().strip()
tty.write(b'\\n'+value[:10]);time.sleep(0.02);tty.write(value[10:]+b'\\n');time.sleep(0.2)
""")
        self.assertEqual(result['observation']['protocol_error'], 'credential-exposed')
        self.assertEqual(result['terminal']['exit'], 0)

    def test_echo_enabled_and_authorization_prompts_receive_no_credential(self):
        for code, failure in (("import select,time;tty=open('/dev/tty','r+b',buffering=0);tty.write(b'Passphrase: ');time.sleep(1.4);raise SystemExit(8 if select.select([tty],[],[],0)[0] else 0)",
                               'terminal-echo-enabled'),
                              (HIDDEN + "import select;tty.write(b'[sudo] password for fixture: ');time.sleep(0.3);raise SystemExit(8 if select.select([tty],[],[],0)[0] else 0)",
                               'authorization-prompt')):
            with self.subTest(failure=failure):
                result = self.run_control(code)
                self.assertEqual((result['observation']['protocol_error'], result['observation']['prompts']), (failure, 0))
                self.assertEqual(result['terminal']['exit'], 0)

    def test_timeout_freezes_matches_and_preserves_the_original_controlling_terminal(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary)/'completed'
            code = HIDDEN + """import pathlib
signal.signal(signal.SIGHUP,lambda *_:os._exit(9))
tty.write(b'Passphrase: ');value=tty.readline();tty.write(b'\\nprefix\\n');time.sleep(1.6)
tty.write(b'late\\n');pathlib.Path(""" + repr(str(marker)) + ").write_text('natural-exit')\n"
            result = self.run_control(code, seconds=1, diagnostics={'prefix': 'prefix', 'late': 'late'})
            self.assertEqual((result['observation']['protocol_error'], result['observation']['retained'],
                              result['observation']['exit']), ('deadline', True, None))
            self.assertEqual(result['observation']['diagnostics'], {'prefix': True, 'late': False})
            self.assertEqual(result['terminal']['exit'], 0)
            self.assertEqual(marker.read_text(), 'natural-exit')

    def test_credential_free_diagnostic_and_incomplete_sequence_are_distinct(self):
        result = self.run_control("print('dependency unavailable');raise SystemExit(7)", prompts=(),
                                  diagnostics={'dependency': 'dependency unavailable'})
        self.assertEqual((result['observation']['protocol_valid'], result['observation']['exit']), (True, 7))
        self.assertEqual(result['observation']['diagnostics'], {'dependency': True})
        result = self.run_control('raise SystemExit(0)')
        self.assertEqual(result['observation']['protocol_error'], 'incomplete-prompt-sequence')

    def test_invalid_private_declarations_refuse_before_launch(self):
        for prompts, credentials, diagnostics, seconds in (([b'Passphrase: '], [], {}, 1),
            ([b'Passphrase: '], [b'short'], {}, 1), ([b'Passphrase:\n'], [SECRET], {}, 1),
            ([b'Passphrase: '], [SECRET+b'\x00'], {}, 1), ([], [], {}, True), ([], [], {}, 301),
            ([], [], {'invalid/name': 'literal'}, 1), ([], [], {'valid': 'newline\n'}, 1)):
            with self.assertRaises(ValueError):
                validate_private_terminal(prompts, credentials, diagnostics, seconds)

    def test_output_overflow_is_frozen_while_the_original_child_finishes(self):
        result = self.run_control("import os;os.write(1,b'x'*(2*1024*1024));raise SystemExit(6)", prompts=())
        self.assertEqual(result['observation']['protocol_error'], 'transcript-limit')
        self.assertEqual(result['observation']['captured_native_bytes'], 1024*1024)
        self.assertEqual(result['terminal']['exit'], 6)

    def test_observer_exception_still_drains_and_reaps_the_original_child(self):
        code = HIDDEN + "signal.signal(signal.SIGHUP,lambda *_:os._exit(9));tty.write(b'Passphrase: ');time.sleep(0.3)"
        child, master = pty.fork()
        if child == 0:
            os.execve(sys.executable, [sys.executable, '-I', '-S', '-B', '-c', code], dict(os.environ))
        emitted = []
        try:
            with patch('lurker_lab.suites.file_crypto.isolation_terminal.terminal_prompt', side_effect=ValueError('observer control')):
                with self.assertRaisesRegex(ValueError, 'observer control'):
                    observe_private_terminal(master, child, [b'Passphrase: '], [SECRET], {}, 5,
                                             lambda *value: emitted.append(value))
        finally:
            os.close(master)
        self.assertEqual(emitted, [('terminal', {'schema': 1, 'pid': child, 'exit': 0, 'retained': False})])
        with self.assertRaises(ChildProcessError):
            os.waitpid(child, os.WNOHANG)
