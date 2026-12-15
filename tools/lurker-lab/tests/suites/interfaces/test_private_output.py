from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import time
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.terminal import execute_terminal, retained_guardians
from lurker_lab.suites.interfaces.terminal_worker import WITHHELD_LOG


SECRET = b'Native-private-key-file-92746013-DO-NOT-PERSIST\x00\xff'


class PrivateFileCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.base = Path(cls.temporary.name)
        cls.archive = cls.base / 'tools.zip'
        cls.packaged = package_tools(cls.archive)
        cls.credential = cls.base / 'private.key'
        cls.credential.write_bytes(SECRET)
        cls.credential.chmod(0o600)

    def setUp(self):
        self.root = self.base / self.id().split('.')[-1]

    def execute(self, code, *, timeout=5, diagnostics=None, **options):
        return execute_terminal([sys.executable, '-c', code, str(self.credential)], self.base,
                                {'HOME': str(self.base), 'PATH': '/usr/bin:/bin'}, self.root, timeout,
                                utc_text(utc_now()+timedelta(seconds=15)), prompts=[], credentials=[],
                                python=sys.executable, tools_archive=self.archive, tools_sha256=self.packaged['sha256'],
                                withhold_output=True, diagnostics=diagnostics, **options)

    def assert_private(self):
        for path in self.root.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(SECRET, data)
                self.assertNotIn(SECRET.hex().encode(), data)

    def test_private_file_content_and_its_encoding_never_enter_persisted_output(self):
        code = """import os,pathlib,sys,time
value=pathlib.Path(sys.argv[1]).read_bytes()
os.write(1,value+b'\\n');os.write(2,value.hex().encode()+b'\\n')
os.write(1,b'classical recipient ');time.sleep(0.02);os.write(1,b'requires post-quantum key\\n')
raise SystemExit(7)
"""
        result = self.execute(code, diagnostics={'classical-rejected': 'classical recipient requires post-quantum key',
                                                  'unobserved': 'different diagnostic class'})
        self.assertEqual((result['status'], result['exit'], result['protocol_valid'], result['retained']), ('completed', 7, True, False))
        self.assertEqual(result['diagnostics'], {'classical-rejected': True, 'unobserved': False})
        self.assertEqual(Path(result['log']).read_bytes(), WITHHELD_LOG)
        self.assertEqual((self.root/'terminal.log').read_bytes(), WITHHELD_LOG)
        self.assert_private()

    def test_private_command_without_diagnostics_can_finish_successfully(self):
        result = self.execute('raise SystemExit(0)')
        self.assertEqual((result['status'], result['exit'], result['prompts'], result['retained']), ('completed', 0, 0, False))
        self.assertEqual(result['diagnostics'], {})
        self.assert_private()

    def test_exact_status_lines_cannot_match_embedded_or_duplicate_status_text(self):
        result = self.execute("print('prefix DECRYPTION_INFO 2 9 0 suffix');print('unique-status');print('duplicate-status');print('duplicate-status')",
                              diagnostics={'embedded': {'line': 'DECRYPTION_INFO 2 9 0'}, 'unique': {'line': 'unique-status'},
                                           'duplicate': {'line': 'duplicate-status'}, 'substring': 'DECRYPTION_INFO 2 9 0'})
        self.assertEqual(result['diagnostics'], {'embedded': False, 'unique': True, 'duplicate': False, 'substring': True})
        self.assert_private()

    def test_timeout_keeps_original_terminal_and_freezes_diagnostic_matches(self):
        code = """import os,pathlib,signal,sys,time
value=pathlib.Path(sys.argv[1]).read_bytes()
signal.signal(signal.SIGHUP,lambda *_: os._exit(9))
os.write(1,value+b'\\nprefix-observed\\n');time.sleep(1.7)
os.write(1,value+b'\\nlate-observation\\n')
"""
        result = self.execute(code, timeout=1, diagnostics={'prefix': 'prefix-observed', 'late': 'late-observation'})
        self.assertEqual((result['status'], result['retained']), ('timeout', True))
        self.assertEqual(result['diagnostics'], {'prefix': True, 'late': False})
        frozen = (self.root/'result.json').read_bytes()
        deadline = time.monotonic()+5
        while time.monotonic()<deadline:
            if (self.root/'eventual.json').is_file() and result['guardian']['pid'] not in retained_guardians():
                break
            time.sleep(0.02)
        self.assertEqual(read_json(self.root/'eventual.json')['exit'], 0)
        self.assertEqual((self.root/'result.json').read_bytes(), frozen)
        self.assert_private()

    def test_unbounded_or_nonliteral_diagnostics_are_rejected_before_launch(self):
        for diagnostics in ({'bad': ''}, {'bad': 'line\nbreak'}, {'bad': 'x'*257}, {'bad': ['arbitrary expression']},
                            {str(number): 'literal' for number in range(33)}):
            with self.subTest(diagnostics=diagnostics), self.assertRaises(ValueError):
                self.execute('raise SystemExit(0)', diagnostics=diagnostics)
            self.assertFalse(self.root.exists())

    def test_withheld_terminal_still_rejects_mismatched_private_prompt_inputs(self):
        with self.assertRaisesRegex(ValueError, 'for each declared prompt'):
            execute_terminal([sys.executable, '-c', 'raise SystemExit(0)'], self.base, {}, self.root, 1,
                             utc_text(utc_now()+timedelta(seconds=5)), prompts=['Passphrase: '], credentials=[],
                             python=sys.executable, tools_archive=self.archive, tools_sha256=self.packaged['sha256'], withhold_output=True)
        self.assertFalse(self.root.exists())

    def test_prompted_secret_and_its_hex_encoding_never_enter_persisted_output(self):
        secret = b'Native-prompt-private-control-3417289'
        code = """import os,termios
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty,termios.TCSANOW,flags)
tty.write(b'Passphrase: ');value=tty.readline().strip();tty.write(b'\\n')
os.write(1,value.hex().encode()+b'\\nfixed completion diagnostic\\n')
"""
        result = execute_terminal([sys.executable, '-c', code], self.base, {'HOME': str(self.base), 'PATH': '/usr/bin:/bin'},
            self.root, 5, utc_text(utc_now()+timedelta(seconds=10)), prompts=['Passphrase: '], credentials=[secret],
            python=sys.executable, tools_archive=self.archive, tools_sha256=self.packaged['sha256'], withhold_output=True,
            diagnostics={'complete': 'fixed completion diagnostic'})
        self.assertEqual((result['status'], result['exit'], result['prompts'], result['diagnostics']), ('completed', 0, 1, {'complete': True}))
        self.assertEqual(Path(result['log']).read_bytes(), WITHHELD_LOG)
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes())
                self.assertNotIn(secret.hex().encode(), path.read_bytes())
