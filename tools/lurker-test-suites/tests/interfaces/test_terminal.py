from datetime import timedelta
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces import terminal, terminal_worker
from lurker_lab.suites.interfaces.terminal import execute_terminal, retained_guardians
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY
from lurker_lab.suites.schema import timestamp
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header, tcrypt_header_profile


SECRET = b"Native-Fixture-Secret-864031"
TCRYPT_TRANSCRIPT = (
    b'VERACRYPT header information for /private/source\r\n'
    b'Version:       \t5\r\nDriver req.:\t1.b\r\nFlags:       \t0x0\r\n'
    b'Sector size:\t512 [bytes]\r\nMK offset:\t131072 [bytes]\r\nVolume size:\t536608768 [bytes]\r\n'
    b'PBKDF2 hash:\tsha512\r\nCipher chain:\taes\r\nCipher mode:\txts-plain64\r\nMK bits:       \t512\r\n'
)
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

    def execute(self, code, timeout=5, prompts=None, credentials=None, extra=(), **options):
        return execute_terminal([sys.executable, "-c", code, *map(str, extra)], self.base,
                                {"HOME": str(self.base), "PATH": "/usr/bin:/bin"}, self.root, timeout,
                                utc_text(utc_now() + timedelta(seconds=15)),
                                prompts=["Passphrase: "] if prompts is None else prompts,
                                credentials=[SECRET] if credentials is None else credentials,
                                python=sys.executable, tools_archive=self.archive, tools_sha256=self.packaged["sha256"], **options)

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

    def test_private_command_creates_owner_only_directories_under_group_writable_login_umask(self):
        output = self.base / "private-command-directory"
        code = HIDDEN + """tty.write(b'Passphrase: ');tty.readline()
os.mkdir(sys.argv[1])
"""
        original = os.umask(0o002)
        try:
            result = self.execute(code, extra=[output], withhold_output=True)
        finally:
            os.umask(original)

        self.assertEqual(result["exit"], 0, result)
        self.assertEqual(output.stat().st_mode & 0o777, 0o700)

    def test_private_failure_keeps_only_fixed_terms(self):
        code = HIDDEN + """tty.write(b'Passphrase: ');tty.readline()
tty.write(b'Permission denied by private-name in cgdconfig')
sys.exit(1)
"""
        result = self.execute(code, withhold_output=True)
        self.assertTrue(result['protocol_valid'])
        self.assertEqual(result['error_terms'], ['Permission denied', 'cgdconfig'])
        self.assertNotIn(b'private-name', (self.root / 'result.json').read_bytes())
        self.assertNotIn(b'private-name', (self.root / 'terminal.log').read_bytes())
        self.assert_private()

    def test_directory_mount_failure_keeps_the_backend_and_close_error_only(self):
        code = HIDDEN + """tty.write(b'Passphrase: ');tty.readline()
tty.write(b'cryptomator mount failed (exit status: 0). Backend did not confirm a clean close on private-name')
sys.exit(1)
"""
        result = self.execute(code, withhold_output=True)
        self.assertEqual(result['error_terms'], ['cryptomator mount failed', 'Backend did not confirm a clean close'])
        for name in ('result.json', 'terminal.log'):
            self.assertNotIn(b'private-name', (self.root / name).read_bytes())
        self.assert_private()

    def test_exit_before_the_first_reply_keeps_the_failure_and_only_known_terms(self):
        code = HIDDEN + "tty.write(b'Prepare CGD snapshot directory: Permission denied on private-name');sys.exit(1)\n"
        result = self.execute(code, withhold_output=True)
        self.assertEqual((result["status"], result["exit"], result["protocol_error"], result["prompts"]),
                         ("protocol-error", 1, "incomplete-prompt-sequence", 0))
        self.assertEqual(result["error_terms"], ["Permission denied", "Prepare CGD snapshot directory"])
        for name in ("result.json", "terminal.log"):
            self.assertNotIn(b"private-name", (self.root / name).read_bytes())
        self.assert_private()

    def test_sudo_terminal_warning_cannot_trigger_a_reply_or_publish_a_path(self):
        code = HIDDEN + """tty.write(b'sudo: unable to restore terminal settings: Inappropriate ioctl for device\\n')
tty.write(b'private-name')
sys.exit(1)
"""
        result = self.execute(code, prompts=[], credentials=[], withhold_output=True)
        self.assertEqual((result['protocol_error'], result['prompts']), ('authorization-prompt', 0))
        self.assertEqual(result['error_terms'], ['sudo:', 'unable to restore terminal settings',
                                                 'Inappropriate ioctl for device'])
        self.assertNotIn(b'private-name', (self.root / 'result.json').read_bytes())
        self.assert_private()

    def test_authorization_text_cannot_trigger_a_reply_or_publish_a_hostname(self):
        code = HIDDEN + "tty.write(b'sudo: unable to resolve host private-name\\n');sys.exit(1)\n"
        result = self.execute(code, prompts=[], credentials=[], withhold_output=True)
        self.assertEqual((result['protocol_error'], result['prompts'], result['exit']), ('authorization-prompt', 0, 1))
        self.assertFalse(result['protocol_valid'])
        self.assertEqual(result['error_terms'], ['sudo:', 'unable to resolve host'])
        for name in ('result.json', 'terminal.log'):
            self.assertNotIn(b'private-name', (self.root / name).read_bytes())
        self.assert_private()

    def test_native_header_transcript_is_withheld_with_only_metadata_published(self):
        transcript = self.base / 'native-header-output'
        transcript.write_bytes(TCRYPT_TRANSCRIPT)
        code = HIDDEN + """tty.write(b'Passphrase: ');tty.readline()
with open(sys.argv[1], 'rb') as source: tty.write(b'\\n' + source.read())
"""
        result = self.execute(code, extra=[transcript], output_profile='tcrypt-header', withhold_output=True)
        self.assertTrue(result['protocol_valid'], result)
        self.assertTrue(all(result['tcrypt_checks'].values()))
        self.assertEqual(result['tcrypt_header'], {'format': 'veracrypt', 'cipher': 'aes', 'header_version': 5,
                                                   'flags': 0, 'sector_bytes': 512, 'payload_offset_bytes': 131072,
                                                   'payload_bytes': 536608768, 'pbkdf2_hash': 'sha512',
                                                   'cipher_mode': 'xts-plain64', 'key_bits': 512})
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'VERACRYPT header information', path.read_bytes(), str(path))
        self.assert_private()

    def test_compact_header_requires_both_unitless_sizes_and_no_extra_fields(self):
        compact = (TCRYPT_TRANSCRIPT.replace(b'Flags:       \t0x0\r\n', b'')
                   .replace(b'Volume size:\t536608768 [bytes]\r\n', b'').replace(b' [bytes]', b''))
        checks = {}
        header = tcrypt_header_profile(compact, checks=checks)
        self.assertEqual(header, expected_tcrypt_header('aes', compact=True))
        self.assertTrue(all(checks.values()))
        for field in ('flags', 'payload_bytes'):
            self.assertNotIn(field, header)
            self.assertNotIn(field, checks)
        for bad in (compact.replace(b'131072', b'131071'), compact + b'Flags:\t0x0\r\n',
                    compact.replace(b'131072', b'131072 [bytes]'), compact.replace(b'512\r\n', b'4096\r\n')):
            self.assertIsNone(tcrypt_header_profile(bad))

    def test_header_diagnostics_publish_only_boolean_fields(self):
        checks = {}
        self.assertIsNone(tcrypt_header_profile(TCRYPT_TRANSCRIPT.replace(b'536608768', SECRET), checks=checks))
        self.assertEqual([field for field, ok in checks.items() if not ok], ['payload_bytes'])
        self.assertTrue(all(type(value) is bool for value in checks.values()))

    def test_native_header_rejects_wrong_format_geometry_cipher_and_duplicate_fields(self):
        for cipher in (b'aes', b'serpent', b'twofish'):
            self.assertEqual(tcrypt_header_profile(TCRYPT_TRANSCRIPT.replace(b'\taes', b'\t' + cipher)),
                             expected_tcrypt_header(cipher.decode()))
        for transcript in (
            TCRYPT_TRANSCRIPT.replace(b'VERACRYPT', b'TCRYPT'),
            TCRYPT_TRANSCRIPT.replace(b'0x0', b'0x1'),
            TCRYPT_TRANSCRIPT.replace(b'536608768', b'536608767'),
            TCRYPT_TRANSCRIPT.replace(b'sha512', b'sha256'),
            TCRYPT_TRANSCRIPT.replace(b'\taes', b'\taes-twofish'),
            TCRYPT_TRANSCRIPT + b'Cipher chain:\taes\r\n',
        ):
            with self.subTest(transcript=transcript):
                self.assertIsNone(tcrypt_header_profile(transcript))

    def test_real_controlling_terminal_supplies_only_the_declared_hidden_prompts(self):
        code = HIDDEN + """tty.write(b'Passphrase: ');first=tty.readline()
tty.write(b'\\nConfirm passphrase: ');second=tty.readline()
tty.write(b'\\nprivate terminal completed\\n')
raise SystemExit(0 if first==second and len(first)>16 else 4)
"""
        with patch.dict(os.environ,{'TZ':'Pacific/Honolulu'}):
            result = self.execute(code, prompts=["Passphrase: ", "Confirm passphrase: "], credentials=[SECRET, SECRET])
        self.assertEqual((result["status"], result["exit"], result["prompts"], result["retained"]), ("completed", 0, 2, False))
        self.assertTrue(result["protocol_valid"])
        self.assertEqual((result['process']['signature_tz'],result['guardian']['signature_tz']),('UTC','UTC'))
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

    def test_no_input_refusal_keeps_the_protocol_failure_after_a_short_exit_gap(self):
        code = HIDDEN + "tty.write(b'[sudo] access refused\\n');time.sleep(0.08);sys.exit(1)\\n"
        result = self.execute(code, prompts=[], credentials=[], withhold_output=True)
        self.assertEqual((result["protocol_error"], result["prompts"]), ("authorization-prompt", 0))
        self.assertEqual((result["status"], result["exit"], result["terminal_eof"], result["retained"]),
                         ("protocol-error", 1, True, False))
        self.assert_private()

    def test_a_live_no_input_refusal_still_retains_its_terminal(self):
        code = HIDDEN + "tty.write(b'[sudo] refusal\\n');time.sleep(0.9);sys.exit(1)\n"
        result = self.execute(code, prompts=[], credentials=[], withhold_output=True)
        self.assertEqual((result["protocol_error"], result["prompts"]), ("authorization-prompt", 0))
        self.assertEqual((result["exit"], result["retained"]), (None, True))
        self.assertEqual(self.finish_retained(result)["exit"], 1)
        self.assert_private()

    def test_finished_authentication_error_is_distinct_from_an_elevation_prompt(self):
        code = HIDDEN + "tty.write(b'Passphrase: ');value=tty.readline();tty.write(b'\\nDecrypting age file: native authentication failed\\n');raise SystemExit(7)\n"
        result = self.execute(code)
        self.assertEqual((result["status"], result["exit"], result["protocol_valid"], result["retained"]), ("completed", 7, True, False))
        self.assert_private()

    def observe_refusal(self, *, publication=21.287, exit_delay=0, exit_code=0, round_limit=60, corrupt=None):
        """Advance only the launcher's clock while a synthetic guardian publishes its original files."""
        self.root = Path(tempfile.mkdtemp(dir=self.base)) / "operation"
        started, elapsed = utc_now(), 0.0
        child = {"pid": 1235, "signature": "child-start", "signature_tz": "UTC"}
        log = self.root / "terminal.log"

        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds

        def prepare():
            atomic_json(self.root / "guardian.json", read_json(self.root / "launcher.json"))
            atomic_json(self.root / "child.json", child)

        def poll():
            if publication is None or elapsed < publication:
                return None
            intent = read_json(self.root / "intent.json")
            atomic_bytes(log, terminal_worker.WITHHELD_LOG)
            receipt = {
                "schema": 1, "status": "completed", "exit": 1, "protocol_valid": True, "protocol_error": None,
                "prompts": 0, "retained": False, "terminal_eof": True, "captured_native_bytes": 42,
                "guardian": read_json(self.root / "guardian.json"), "process": child,
                "started": intent["started"], "ended": utc_text(started + timedelta(seconds=7.322)),
                "duration_ms": 7322, "deadline": intent["deadline"], "log": str(log),
                "terminal_log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
                "output_policy": "withhold", "diagnostics": {"refusal": True},
            }
            atomic_json(self.root / "result.json", receipt)
            if corrupt:
                corrupt(receipt)
            return None

        def wait_for_exit(timeout):
            advance(min(exit_delay, timeout))
            if timeout < exit_delay:
                raise subprocess.TimeoutExpired("terminal guardian", timeout)
            return exit_code

        with patch.object(terminal.subprocess, "Popen") as launch, patch.object(terminal, "time") as clock, \
             patch.object(terminal, "utc_now", side_effect=lambda: started + timedelta(seconds=elapsed)), \
             patch.object(terminal, "birth_signature", return_value="guardian-start"), \
             patch.object(terminal, "_guardians", {}) as guardians:
            clock.monotonic = lambda: elapsed
            clock.sleep = advance
            guardian = launch.return_value
            guardian.pid = 1234
            guardian.stdin.close.side_effect = prepare
            guardian.poll = poll
            guardian.wait.side_effect = wait_for_exit
            result = execute_terminal([sys.executable, "-c", "raise SystemExit(1)"], self.base,
                                      {"HOME": str(self.base), "PATH": "/usr/bin:/bin"}, self.root, 15,
                                      utc_text(started + timedelta(seconds=round_limit)), managed=True,
                                      prompts=[], credentials=[], python=sys.executable, tools_archive=self.archive,
                                      tools_sha256=self.packaged["sha256"], withhold_output=True, diagnostics={"refusal": "exists"})
            launch.assert_called_once()
            guardian.send_signal.assert_not_called()
            guardian.kill.assert_not_called()
            guardian.terminate.assert_not_called()
            self.assertEqual(read_json(self.root / "observation.json"), result)
            self.assertEqual(Path(result["log"]).read_bytes(), terminal_worker.WITHHELD_LOG)
            return result, elapsed, guardians

    def test_guardian_exit_can_use_the_remaining_operation_budget(self):
        result, elapsed, guardians = self.observe_refusal(publication=8, exit_delay=4)
        self.assertEqual((result["status"], result["exit"], result["protocol_valid"], result["retained"]),
                         ("completed", 1, True, False))
        self.assertAlmostEqual(elapsed, 12, delta=0.02)
        self.assertEqual(guardians, {})

    def test_guardian_freezes_completion_before_the_log_sync(self):
        self.root.mkdir(mode=0o700)
        deadline = utc_text(utc_now() + timedelta(seconds=10))
        atomic_json(self.root / "intent.json", {"argv": [sys.executable, "-c", "pass"], "cwd": str(self.base),
                    "environment": {"PATH": "/usr/bin:/bin"}, "prompts": [], "deadline": deadline})

        def now():
            # Model a slow terminal.log sync without sleeping or delaying the command.
            return utc_now() + timedelta(seconds=30 if (self.root / "terminal.log").exists() else 0)

        with patch.object(terminal_worker, "utc_now", side_effect=now):
            terminal_worker.serve(self.root, [])
        result = read_json(self.root / "result.json")
        self.assertEqual((result["status"], result["exit"]), ("completed", 0))
        self.assertLess(timestamp(result["ended"]), timestamp(deadline))
        self.assertGreater(now(), timestamp(deadline))

    def test_late_publication_allows_an_independent_exit_wait_without_extending_the_command(self):
        result, elapsed, guardians = self.observe_refusal(exit_delay=4.5)
        self.assertAlmostEqual(elapsed, 25.787, delta=0.02)
        self.assertEqual(guardians, {})
        self.assertEqual((result["status"], result["exit"], result["retained"]), ("completed", 1, False))
        self.assertEqual((result["duration_ms"], result["diagnostics"]), (7322, {"refusal": True}))
        frozen = read_json(self.root / "result.json")
        self.assertEqual(frozen | {"log": result["log"], "argv": result["argv"]}, result)
        self.assertEqual(timestamp(result["deadline"]) - timestamp(result["started"]), timedelta(seconds=15))

    def test_missing_publication_stops_within_the_observer_and_round_limits(self):
        for limit, expected in ((60, 24), (19, 19)):
            with self.subTest(limit=limit):
                result, elapsed, guardians = self.observe_refusal(publication=None, round_limit=limit)
                self.assertAlmostEqual(elapsed, expected, delta=0.01)
                self.assertEqual((result["status"], result["retained"]), ("observer-timeout", True))
                self.assertEqual(result["process"], read_json(self.root / "child.json"))
                self.assertIn(1234, guardians)
                self.assertFalse((self.root / "result.json").exists())

    def test_unconfirmed_guardian_exit_keeps_the_original_receipt_and_ownership(self):
        for delay, code, limit, error in ((30, 0, 60, "guardian-exit-unconfirmed"),
                                          (4, 0, 23, "guardian-exit-unconfirmed"),
                                          (0, 2, 60, "guardian-exit-failed")):
            with self.subTest(error=error, limit=limit):
                result, elapsed, guardians = self.observe_refusal(exit_delay=delay, exit_code=code, round_limit=limit)
                self.assertEqual((result["protocol_valid"], result["protocol_error"], result["retained"]), (False, error, True))
                self.assertEqual(read_json(self.root / "result.json")["status"], "completed")
                self.assertAlmostEqual(elapsed, min(limit, 21.287 + min(delay, 5)), delta=0.02)
                self.assertEqual(1234 in guardians, bool(delay))

    def test_a_late_receipt_must_match_the_launch_log_and_actual_completion(self):
        changes = {
            "child": lambda r: atomic_json(self.root / "child.json", r["process"] | {"signature": "reused"}),
            "guardian": lambda r: atomic_json(self.root / "guardian.json", r["guardian"] | {"signature": "reused"}),
            "launcher": lambda r: atomic_json(self.root / "launcher.json", r["guardian"] | {"signature": "reused"}),
            "bad-json": lambda _: (self.root / "result.json").write_bytes(b"{"),
            "missing-log": lambda _: (self.root / "terminal.log").unlink(),
            "altered-log": lambda _: (self.root / "terminal.log").write_bytes(b"unverified"),
        }
        for name, value in (("ended", "late"), ("deadline", "late"), ("exit", False), ("terminal_eof", False),
                            ("duration_ms", 15001), ("log", "/wrong/log"), ("terminal_log_sha256", "0" * 64),
                            ("protocol_valid", False), ("diagnostics", {"refusal": 1})):
            def change(r, field=name, replacement=value):
                if replacement == "late":
                    replacement = utc_text(timestamp(r["deadline"]) + timedelta(seconds=1))
                atomic_json(self.root / "result.json", r | {field: replacement})
            changes[name] = change
        for name, corrupt in changes.items():
            with self.subTest(name=name):
                result, _, guardians = self.observe_refusal(corrupt=corrupt)
                self.assertEqual((result["status"], result["protocol_valid"], result["retained"]), ("observer-timeout", False, True))
                self.assertIsNone(result["diagnostics"]["refusal"])
                self.assertIn(1234, guardians)
                self.assertTrue((self.root / "result.json").exists())

    def test_private_passphrase_entry_supplies_utf8_and_empty_lines(self):
        secret = '  Example 密碼 with spaces  '.encode()
        code = HIDDEN + """tty.write(b'Passphrase: ');value=tty.readline()
tty.write(b'\\nConfirm passphrase: ');empty=tty.readline()
good=value.startswith(b'  ') and value.endswith(b'  \\n') and any(byte>127 for byte in value) and empty==b'\\n'
raise SystemExit(0 if good else 7)
"""
        result = self.execute(code, prompts=['Passphrase: ', 'Confirm passphrase: '], credentials=[secret, b''],
                              withhold_output=True, credential_mode=PASSPHRASE_ENTRY)
        self.assertEqual((result['status'], result['exit'], result['prompts'], result['retained']), ('completed', 0, 2, False))
        for path in self.root.iterdir():
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes())

    def test_private_passphrase_entry_sends_only_the_cancellation_byte(self):
        code = HIDDEN + """flags[3]&=~(termios.ICANON|termios.ISIG)
termios.tcsetattr(tty.fileno(),termios.TCSANOW,flags)
tty.write(b'Passphrase: ')
raise SystemExit(1 if tty.read(1)==b'\\x03' else 7)
"""
        result = self.execute(code, credentials=[None], withhold_output=True, credential_mode=PASSPHRASE_ENTRY)
        self.assertEqual((result['status'], result['exit'], result['prompts'], result['retained']), ('completed', 1, 1, False))

    def test_passphrase_entry_cannot_publish_terminal_output(self):
        with self.assertRaisesRegex(ValueError, 'private terminal output'):
            self.execute('raise SystemExit(0)', credentials=[None], credential_mode=PASSPHRASE_ENTRY)
        self.assertFalse(self.root.exists())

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

    def test_executor_timeout_reaps_the_direct_child_that_ignores_term(self):
        code = HIDDEN + """signal.signal(signal.SIGTERM, signal.SIG_IGN)
tty.write(b'Passphrase: ');tty.readline();time.sleep(30)
"""
        started = time.monotonic()
        result = self.execute(code, timeout=1, managed=True)
        self.assertLess(time.monotonic() - started, 8)
        self.assertEqual((result["status"], result["retained"]), ("timeout", False))
        self.assertTrue(result["terminal_eof"])
        self.assertLess(result["exit"], 0)
        self.assert_private()

    def test_executor_keeps_the_failed_prompt_after_a_late_exit(self):
        code = HIDDEN + """tty.write(b'Password: ');time.sleep(0.12)"""
        result = self.execute(code, managed=True)
        self.assertFalse(result["protocol_valid"])
        self.assertFalse(result["retained"])
        self.assertEqual(result["exit"], 0)
        self.assert_private()

    def test_credential_in_an_argument_is_rejected_before_a_terminal_launch(self):
        with self.assertRaisesRegex(ValueError, "public command inputs"):
            self.execute("raise SystemExit(0)", extra=[SECRET.decode()])
        self.assertFalse(self.root.exists())

    @unittest.skipUnless(platform.system() == 'Linux', 'Linux retains a terminal held by a detached process')
    def test_a_short_terminal_release_gap_after_child_exit_can_complete(self):
        code = HIDDEN + r"""tty.write(b'Passphrase: ');tty.readline()
reader,writer=os.pipe()
if os.fork():
 os.close(writer);os.read(reader,1);os._exit(0)
os.close(reader);os.setsid()
os.write(writer,b'R');os.close(writer)
time.sleep(0.14)
tty.write(b'\nfinal native output\n')
os._exit(0)
"""
        result = self.execute(code)
        self.assertEqual((result['status'], result['exit'], result['terminal_eof'], result['retained']),
                         ('completed', 0, True, False))
        self.assertIn(b'final native output', Path(result['log']).read_bytes())
        self.assert_private()

    def test_exited_parent_cannot_close_a_terminal_still_held_by_a_detached_descendant(self):
        marker=self.base/'descendant-completion.txt'
        pidfile=self.base/'descendant.pid'
        code=HIDDEN+'''import json,pathlib,subprocess
tty.write(b'Passphrase: ');tty.readline()
reader,writer=os.pipe()
child=os.fork()
if child:
 os.close(writer);os.read(reader,1);os._exit(0)
os.close(reader);os.setsid()
birth=subprocess.check_output(['/bin/ps','-p',str(os.getpid()),'-o','lstart='],
                              env=dict(os.environ,LC_ALL='C',TZ='UTC'),text=True).strip()
pathlib.Path(sys.argv[2]).write_text(json.dumps({'pid':os.getpid(),'signature':birth}))
os.write(writer,b'R');os.close(writer)
signal.signal(signal.SIGHUP,lambda *_: (pathlib.Path(sys.argv[1]).write_text('hup'),os._exit(3)))
time.sleep(1.2)
try:tty.write(b'\\nlate output\\n')
except OSError:pathlib.Path(sys.argv[1]).write_text('tty-closed')
else:pathlib.Path(sys.argv[1]).write_text('completed')
os._exit(0)
'''
        result=self.execute(code,extra=[marker,pidfile])
        self.assertEqual(result['exit'],0)
        frozen=(self.root/'result.json').read_bytes()
        if platform.system()=='Linux':
            self.assertEqual((result['retained'],result['terminal_eof']),(True,False))
            self.assertEqual(self.finish_retained(result)['exit'],0)
            self.assertEqual(marker.read_text(),'completed')
        else:
            # BSD revokes the terminal when its session leader exits. Prove
            # kernel EOF preceded the guardian's close, then observe the
            # detached fixture's own natural completion separately.
            self.assertEqual((result['retained'],result['terminal_eof']),(False,True))
            deadline=time.monotonic()+5
            while not marker.exists() and time.monotonic()<deadline:time.sleep(0.02)
            self.assertTrue(marker.exists());self.assertEqual(marker.read_text(),'tty-closed')
        original=read_json(pidfile);deadline=time.monotonic()+5
        while True:
            observed=subprocess.run(['/bin/ps','-p',str(original['pid']),'-o','lstart='],capture_output=True,text=True,
                                    env=dict(os.environ,LC_ALL='C',TZ='UTC'))
            absent=observed.returncode==1 and not observed.stdout.strip() and not observed.stderr
            replaced=observed.returncode==0 and observed.stdout.strip() and observed.stdout.strip()!=original['signature'] and not observed.stderr
            if absent or replaced:break
            self.assertEqual(observed.returncode,0,'native ps could not establish original process state')
            self.assertEqual(observed.stderr,'')
            self.assertLess(time.monotonic(),deadline,'the original detached fixture is still present')
            time.sleep(0.02)
        self.assertEqual((self.root/'result.json').read_bytes(),frozen)
        self.assert_private()
