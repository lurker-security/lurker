from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import time
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.commands import utc_now, utc_text
from lurker_lab.suites.terminal import execute_terminal, retained_guardians


SECRET = b"Native-Fixture-Secret-864031"
HIDDEN = """import os,signal,sys,termios,time
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty.fileno());flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty.fileno(),termios.TCSANOW,flags)
"""


class PrivateTerminalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.base = Path(cls.temporary.name)
        cls.archive = cls.base / "tools.zip"
        cls.packaged = package_tools(cls.archive)

    def setUp(self):
        self.root = self.base / self.id().split(".")[-1]

    def execute(self, code, timeout=5, prompts=None, credentials=None, extra=()):
        return execute_terminal([sys.executable, "-c", code, *map(str, extra)], self.base,
                                {"HOME": str(self.base), "PATH": "/usr/bin:/bin"}, self.root, timeout,
                                utc_text(utc_now() + timedelta(seconds=15)),
                                prompts=prompts or ["Passphrase: "], credentials=credentials or [SECRET],
                                python=sys.executable, tools_archive=self.archive, tools_sha256=self.packaged["sha256"])

    def finish_retained(self, result):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if (self.root / "eventual.json").is_file() and result["guardian"]["pid"] not in retained_guardians():
                return read_json(self.root / "eventual.json")
            time.sleep(0.02)
        self.fail("native fixture did not finish its retained process naturally")

    def assert_private(self):
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET, path.read_bytes(), str(path))

    def test_real_controlling_terminal_supplies_only_the_declared_hidden_prompts(self):
        code = HIDDEN + """tty.write(b'Passphrase: ');first=tty.readline()
tty.write(b'\\nConfirm passphrase: ');second=tty.readline()
tty.write(b'\\nprivate terminal completed\\n')
raise SystemExit(0 if first==second and len(first)>16 else 4)
"""
        result = self.execute(code, prompts=["Passphrase: ", "Confirm passphrase: "], credentials=[SECRET, SECRET])
        self.assertEqual((result["status"], result["exit"], result["prompts"], result["retained"]), ("completed", 0, 2, False))
        self.assertTrue(result["protocol_valid"])
        self.assertIn(b"private terminal completed", Path(result["log"]).read_bytes())
        self.assert_private()

    def test_echo_enabled_prompt_receives_no_credential(self):
        marker = self.base / "echo-input.txt"
        code = """import pathlib,select,sys,time
tty=open('/dev/tty','r+b',buffering=0);tty.write(b'Passphrase: ');time.sleep(1.8)
pathlib.Path(sys.argv[1]).write_text('input' if select.select([tty],[],[],0)[0] else 'no-input')
"""
        result = self.execute(code, extra=[marker])
        self.assertEqual(result["protocol_error"], "terminal-echo-enabled")
        self.assertEqual(result["prompts"], 0)
        self.finish_retained(result)
        self.assertEqual(marker.read_text(), "no-input")
        self.assert_private()

    def test_authorization_prompt_never_receives_the_test_credential(self):
        code = HIDDEN + "tty.write(b'[sudo] password for native-fixture: ');time.sleep(0.5)\n"
        result = self.execute(code)
        self.assertEqual((result["protocol_error"], result["prompts"]), ("authorization-prompt", 0))
        self.finish_retained(result)
        self.assert_private()

    def test_finished_authentication_error_is_distinct_from_an_elevation_prompt(self):
        code = HIDDEN + "tty.write(b'Passphrase: ');value=tty.readline();tty.write(b'\\nDecrypting age file: native authentication failed\\n');raise SystemExit(7)\n"
        result = self.execute(code)
        self.assertEqual((result["status"], result["exit"], result["protocol_valid"], result["retained"]), ("completed", 7, True, False))
        self.assert_private()

    def test_exposed_credential_is_rejected_and_redacted_before_any_file_is_written(self):
        code = HIDDEN + """tty.write(b'Passphrase: ');value=tty.readline().strip()
tty.write(b'\\n'+value[:10]);time.sleep(0.02);tty.write(value[10:]+b'\\n');time.sleep(0.3)
"""
        result = self.execute(code)
        self.assertEqual(result["protocol_error"], "credential-exposed")
        self.finish_retained(result)
        self.assertIn(b"[REDACTED]", Path(result["log"]).read_bytes())
        self.assert_private()

    def test_timeout_retains_the_terminal_and_immutable_prefix_until_natural_exit(self):
        marker = self.base / "timeout-completion.txt"
        code = HIDDEN + """import pathlib
signal.signal(signal.SIGHUP,lambda *_: pathlib.Path(sys.argv[1]).write_text('hup'))
tty.write(b'Passphrase: ');value=tty.readline();time.sleep(1.7)
if not pathlib.Path(sys.argv[1]).exists():pathlib.Path(sys.argv[1]).write_text('completed')
"""
        result = self.execute(code, timeout=1, extra=[marker])
        self.assertEqual((result["status"], result["retained"]), ("timeout", True))
        frozen = (self.root / "result.json").read_bytes()
        self.assertEqual(self.finish_retained(result)["exit"], 0)
        self.assertEqual(marker.read_text(), "completed")
        self.assertEqual((self.root / "result.json").read_bytes(), frozen)
        self.assert_private()

    def test_credential_in_an_argument_is_rejected_before_a_terminal_launch(self):
        with self.assertRaisesRegex(ValueError, "public command inputs"):
            self.execute("raise SystemExit(0)", extra=[SECRET.decode()])
        self.assertFalse(self.root.exists())

    def test_exited_parent_cannot_close_a_terminal_still_held_by_a_detached_descendant(self):
        marker=self.base/'descendant-completion.txt'
        code=HIDDEN+'''import pathlib
tty.write(b'Passphrase: ');tty.readline()
reader,writer=os.pipe()
child=os.fork()
if child:
 os.close(writer);os.read(reader,1);os._exit(0)
os.close(reader);os.setsid();os.write(writer,b'R');os.close(writer)
signal.signal(signal.SIGHUP,lambda *_: (pathlib.Path(sys.argv[1]).write_text('hup'),os._exit(3)))
time.sleep(1.2)
try:tty.write(b'\\nlate output\\n')
except OSError:pathlib.Path(sys.argv[1]).write_text('tty-closed')
else:pathlib.Path(sys.argv[1]).write_text('completed')
os._exit(0)
'''
        result=self.execute(code,extra=[marker])
        self.assertEqual((result['exit'],result['retained']),(0,True))
        frozen=(self.root/'result.json').read_bytes()
        self.assertEqual(self.finish_retained(result)['exit'],0)
        self.assertEqual(marker.read_text(),'completed')
        self.assertEqual((self.root/'result.json').read_bytes(),frozen)
        self.assert_private()
