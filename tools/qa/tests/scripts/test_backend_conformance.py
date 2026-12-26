"""Conformance harness invariants; no real encryption, mount or device operation."""
import errno
import importlib.util
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from lurker_lab.common.scratch import scratch_root
import unittest
from unittest import mock

NATIVE = Path(__file__).resolve().parents[2] / "src/native"
spec = importlib.util.spec_from_file_location("sqlite_campaign", NATIVE / "sqlite_campaign.py")
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)
fat32_geometry = runpy.run_path(str(NATIVE / "dragonfly_fat32.py"))["fat32_geometry"]


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lurker-harness-unit-", dir=scratch_root())
        self.root = Path(self.temp.name).resolve()
        self.binary = self.root / "fake-cli"
        self.binary.write_text("import sys\nsys.exit(0)\n")
        self.binary.chmod(0o700)

    def tearDown(self):
        self.temp.cleanup()

    def options(self, *extras):
        with mock.patch.object(harness.os, "geteuid", return_value=1000):
            return harness.parse_args(["--binary", str(self.binary), "--backend", "gocryptfs", "--root", str(self.root), *extras])

    def test_log_read_error_after_execution_is_not_a_prerequisite(self):
        args = ["--binary", str(self.binary), "--backend", "gocryptfs", "--root", str(self.root)]
        with mock.patch.object(harness.Suite, "run", return_value={"status": "failed"}), \
             mock.patch.object(harness, "worker_report", side_effect=ValueError("damaged log")), \
             mock.patch("builtins.print") as output:
            self.assertEqual(harness.main(args), 3)
        self.assertEqual(json.loads(output.call_args.args[0])["status"], "error")

    def test_worker_report_redacts_credentials_and_refuses_external_log_links(self):
        suite = harness.Suite(self.options())
        log = suite.logs / "open.log"
        log.write_text(suite.password + " " + suite.wrong)
        report = harness.worker_report(suite)
        self.assertEqual(report["logs"], {"open.log": "[REDACTED] [REDACTED]"})
        self.assertNotIn("logs", suite.result)
        (suite.logs / "other.log").symlink_to(self.binary)
        with self.assertRaises(OSError):
            harness.worker_report(suite)

    def test_busy_timeout_cannot_pass_even_with_a_live_mount(self):
        suite = harness.Suite(self.options())
        with mock.patch.object(suite, "cli", return_value={"exit_code": 124}), \
             mock.patch.object(harness.os.path, "ismount", return_value=True), \
             mock.patch.object(suite, "verify") as verify:
            with self.assertRaisesRegex(AssertionError, "Busy close did not complete"):
                suite.busy()
            verify.assert_not_called()

    def test_independent_reader_must_see_committed_payload(self):
        suite = harness.Suite(self.options())
        reader = mock.Mock()
        reader.execute.return_value.fetchone.return_value = (b"different",)
        connect = harness.sqlite3.connect
        with mock.patch.object(harness.sqlite3, "connect", side_effect=[connect(self.root / "wal.sqlite"), reader]):
            with self.assertRaisesRegex(AssertionError, "Independent WAL reader"):
                suite.write_sqlite_workload()

    def test_reports_default_to_the_existing_suite_root(self):
        suite = harness.Suite(self.options())
        self.assertEqual(suite.report_root, suite.root)
        self.assertEqual(suite.logs.parent, suite.root)
        self.assertTrue((suite.root / "result.json").is_file())
        self.assertTrue((suite.root / "owner.json").is_file())

    def test_explicit_artifact_and_backend_are_mandatory(self):
        with self.assertRaises(SystemExit):
            harness.parse_args([])
        with self.assertRaises(SystemExit):
            harness.parse_args(["--binary", "/missing/cli", "--backend", "geli"])
        with self.assertRaises(SystemExit):
            self.options("--cipher", "aes")

    def test_private_reports_and_transcripts_need_no_followup_chmod(self):
        target = self.root / "report.json"
        self.binary.write_text("print('public diagnostic')\n")
        with mock.patch.object(harness.os, "chmod", side_effect=AssertionError("Unsupported backing chmod must not be needed")):
            harness.atomic_json(target, {"sequence": 1})
            with target.open("rb") as held:
                harness.atomic_json(target, {"sequence": 2})
                self.assertEqual(json.loads(held.read()), {"sequence": 1})
            log = self.root / "private.log"
            self.assertEqual(harness.terminal([sys.executable, str(self.binary)], None, 5, log)["exit_code"], 0)
        self.assertEqual(json.loads(target.read_text()), {"sequence": 2})
        for path in [target, log]:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        target.with_name("report.json.tmp").symlink_to(self.binary)
        with self.assertRaises(FileExistsError):
            harness.atomic_json(target, {"sequence": 3})
        self.assertEqual(json.loads(target.read_text()), {"sequence": 2})
        self.assertEqual(self.binary.read_text(), "print('public diagnostic')\n")

    def test_dragonfly_fat32_boot_sector_reports_addressable_aligned_data(self):
        packet = bytearray(512)
        struct.pack_into("<HBHBHH", packet, 11, 512, 8, 32, 2, 0, 0)
        struct.pack_into("<II", packet, 32, 531968, 520)
        struct.pack_into("<I", packet, 44, 2)
        packet[-2:] = b"\x55\xaa"
        evidence = fat32_geometry(packet, 531968)
        self.assertEqual(evidence["cluster_bytes"], 4096)
        self.assertEqual(evidence["data_offset_bytes"], 548864)
        self.assertGreaterEqual(evidence["table_entries"], evidence["clusters"] + 2)
        with self.assertRaisesRegex(AssertionError, "volume serial"):
            fat32_geometry(packet, 531968, include_serial=True)
        packet[66] = 0x29
        struct.pack_into("<I", packet, 67, 0x125a4083)
        self.assertEqual(fat32_geometry(packet, 531968, include_serial=True),
                         evidence | {"volume_serial": "125a4083"})
        with self.assertRaisesRegex(AssertionError, "capacity"):
            fat32_geometry(packet, 531967)
        for offset, value, error in (
            (13, 4, "cluster size"), (14, 33, "data alignment"), (36, 24, "table cannot address"),
        ):
            bad = bytearray(packet)
            bad[offset] = value
            if offset == 36:
                bad[offset + 1] = 0
            with self.subTest(offset=offset), self.assertRaisesRegex(AssertionError, error):
                fat32_geometry(bad, 531968)

    def test_allocates_private_child_and_never_reuses_supplied_parent(self):
        sentinel = self.root / "user-data"
        sentinel.write_text("preserve")
        suite = harness.Suite(self.options())
        self.assertEqual(suite.root.parent, self.root)
        self.assertNotEqual(suite.root, self.root)
        self.assertEqual(suite.root.stat().st_mode & 0o777, 0o700)
        self.assertFalse(suite.source.exists())
        self.assertEqual(sentinel.read_text(), "preserve")
        record = json.loads((suite.root / "result.json").read_text())
        self.assertNotIn(suite.password, json.dumps(record))
        self.assertEqual(record["binary_sha256"], harness.file_hash(self.binary))

    def test_failed_stage_stops_and_retains_evidence(self):
        suite = harness.Suite(self.options())
        with mock.patch.object(suite, "create", side_effect=RuntimeError("backend unavailable")), mock.patch.object(suite, "mount") as mount:
            result = suite.run()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["counts"], {"passed": 0, "failed": 1, "skipped": 0})
        self.assertTrue(result["retained"])
        mount.assert_not_called()
        self.assertTrue((suite.root / "result.json").exists())

    def test_application_io_records_independent_failures(self):
        suite = harness.Suite(self.options())
        invalid = OSError(errno.EINVAL, "Invalid argument")
        lock_error = harness.sqlite3.OperationalError("disk I/O error")
        lock_error.sqlite_errorname = "SQLITE_IOERR_LOCK"
        with mock.patch.object(suite, "write_profile_file", side_effect=invalid), \
             mock.patch.object(suite, "sync_dir", side_effect=invalid) as sync, \
             mock.patch.object(suite, "write_sqlite_workload", side_effect=lock_error):
            with self.assertRaisesRegex(AssertionError, "utf8-file-fsync.*sqlite-full-wal"):
                suite.case("application-io", suite.write_workload)
        self.assertEqual((suite.mountpoint / "atomic.data").read_bytes(), b"initial")
        self.assertEqual(sync.call_args_list, [mock.call(suite.mountpoint)] * 2)
        case = json.loads((suite.root / "result.json").read_text())["cases"][-1]
        self.assertEqual(case["status"], "failed")
        checks = {check["name"]: check for check in case["io_checks"]}
        self.assertEqual(checks["atomic-rename-and-truncate"]["status"], "passed")
        self.assertEqual(checks["utf8-file-fsync"]["errno"], errno.EINVAL)
        self.assertEqual(checks["rename-directory-fsync"]["errno"], errno.EINVAL)
        self.assertEqual(checks["application-directory-fsync"]["errno"], errno.EINVAL)
        self.assertEqual(checks["sqlite-full-wal"]["sqlite_error"], "SQLITE_IOERR_LOCK")

    def test_successful_cli_without_mount_is_not_a_pass(self):
        suite = harness.Suite(self.options())
        suite.result["cases"].append({"name": "unlock", "status": "running"})
        with mock.patch.object(suite, "cli"), mock.patch.object(harness.os.path, "ismount", return_value=False):
            with self.assertRaisesRegex(AssertionError, "without a mount"):
                suite.mount()

    def test_rejected_create_must_preserve_inode_and_cgd_metadata(self):
        suite = harness.Suite(self.options())
        suite.source.write_bytes(b"existing-image")
        params = suite.source.with_name(suite.source.name + ".cgdparams")
        params.write_bytes(b"necessary-recovery-metadata")
        before = harness.snapshot(suite.source)
        params.write_bytes(b"changed")
        self.assertNotEqual(before, harness.snapshot(suite.source))
        def replacement(*_args, **_kwargs):
            suite.source.unlink()
            suite.source.write_bytes(b"changed")
        with mock.patch.object(suite, "cli", side_effect=replacement):
            with self.assertRaisesRegex(AssertionError, "modified"):
                suite.no_overwrite()

    def test_native_prompt_is_answered_without_echo_or_logged_secret(self):
        self.binary.write_text("""import getpass
import sys

a = getpass.getpass('Enter passphrase for /tmp/my vault:disk: ')
b = getpass.getpass('Confirm passphrase: ')
sys.exit(0 if a == b and a.startswith('  ') and a.endswith('  ') else 1)
""")
        secret = "  密碼 secret  "
        log = self.root / "terminal.log"
        result = harness.terminal([sys.executable, str(self.binary)], secret, 5, log)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["prompts"], 2)
        self.assertNotIn(secret, log.read_text())

    def test_diagnostic_with_password_in_a_path_is_not_a_prompt(self):
        diagnostic = "Error: mount /tmp/veracrypt-aes-password/mount: fixture unavailable"
        self.binary.write_text(f"import sys\nprint({diagnostic!r})\nsys.exit(1)\n")
        log = self.root / "password-in-path.log"
        result = harness.terminal([sys.executable, str(self.binary)], None, 5, log)
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["prompts"], 0)
        self.assertIn(diagnostic, log.read_text())

    def test_exec_failure_stays_in_the_child_process(self):
        log = self.root / "exec-failure.log"
        result = harness.terminal([str(self.binary)], None, 5, log)
        self.assertEqual(result["exit_code"], 127)
        self.assertFalse(result["timed_out"])
        self.assertIn("Cannot execute CLI", log.read_text())

    def test_prompt_before_delayed_noecho_and_flush_preserves_both_inputs(self):
        self.binary.write_text("""import sys, termios, time
fd = sys.stdin.fileno()
original = termios.tcgetattr(fd)
answers = []
for prompt in ['Passphrase: ', 'Verify passphrase: ']:
    termios.tcsetattr(fd, termios.TCSANOW, original)
    sys.stdout.write(prompt)
    sys.stdout.flush()
    time.sleep(0.08)
    hidden = termios.tcgetattr(fd)
    hidden[3] &= ~termios.ECHO
    termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
    answers.append(sys.stdin.readline().rstrip('\\n'))
termios.tcsetattr(fd, termios.TCSANOW, original)
sys.exit(0 if answers == ['  密碼 delayed secret  '] * 2 else 1)
""")
        secret = "  密碼 delayed secret  "
        log = self.root / "delayed-echo.log"
        result = harness.terminal([sys.executable, str(self.binary)], secret, 3, log)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["prompts"], 2)
        self.assertFalse(result["timed_out"])
        self.assertNotIn(secret, log.read_text())

    def test_prompt_that_never_disables_echo_fails_without_sending_secret(self):
        self.binary.write_text("import sys, time\nsys.stdout.write('Password: '); sys.stdout.flush()\ntime.sleep(10)\n")
        log = self.root / "never-noecho.log"
        with mock.patch.object(harness, "ECHO_WAIT_TIMEOUT", 0.1):
            with self.assertRaisesRegex(RuntimeError, "never disabled terminal echo"):
                harness.terminal([sys.executable, str(self.binary)], "must-not-be-sent", 2, log)
        self.assertNotIn("must-not-be-sent", log.read_text())

    def test_echoed_credential_fails_and_is_redacted(self):
        self.binary.write_text("import getpass\nprint(getpass.getpass('Password: '))\n")
        secret = "must-never-be-logged"
        log = self.root / "echo.log"
        with self.assertRaisesRegex(RuntimeError, "exposed a credential"):
            harness.terminal([sys.executable, str(self.binary)], secret, 5, log)
        self.assertNotIn(secret, log.read_text())
        self.assertIn("[REDACTED]", log.read_text())

    def test_unexpected_sudo_prompt_never_receives_vault_secret(self):
        self.binary.write_text("import getpass\ngetpass.getpass('[sudo] password for user: ')\n")
        log = self.root / "sudo.log"
        with self.assertRaisesRegex(RuntimeError, "Unexpected authorization"):
            harness.terminal([sys.executable, str(self.binary)], "vault-secret", 5, log)
        self.assertNotIn("vault-secret", log.read_text())

    def test_timeout_is_recorded_and_only_owned_child_is_stopped(self):
        self.binary.write_text("import time\ntime.sleep(10)\n")
        log = self.root / "timeout.log"
        result = harness.terminal([sys.executable, str(self.binary)], None, 0.1, log)
        self.assertTrue(result["timed_out"])
        self.assertNotEqual(result["exit_code"], 0)

    def test_alias_duplicate_preserves_cgd_parameters_and_checks_real_mount(self):
        suite = harness.Suite(self.options())
        suite.source.write_bytes(b"vault")
        params = suite.source.with_name(suite.source.name + ".cgdparams")
        params.write_bytes(b"required parameters")
        with mock.patch.object(suite, "cli") as cli, \
             mock.patch.object(suite, "verify"), \
             mock.patch.object(harness.os.path, "ismount", return_value=False):
            suite.aliased_duplicate()
        alias = suite.root / "source alias"
        self.assertEqual(alias.stat().st_ino, suite.source.stat().st_ino)
        self.assertEqual(alias.with_name(alias.name + ".cgdparams").stat().st_ino, params.stat().st_ino)
        self.assertIn(str(alias), cli.call_args.args[0])
        self.assertFalse(cli.call_args.kwargs["expected"])

    def test_alias_duplicate_never_treats_attached_storage_as_a_pass(self):
        suite = harness.Suite(self.options())
        suite.source.mkdir()
        with mock.patch.object(suite, "cli"), \
             mock.patch.object(harness.os.path, "ismount", return_value=True):
            with self.assertRaisesRegex(AssertionError, "bypassed duplicate"):
                suite.aliased_duplicate()

    def test_cleanup_locks_vaults_and_unmounts_directories(self):
        for backend, action in [("gocryptfs", "unmount"), ("geli", "close")]:
            options = self.options()
            options.backend = backend
            suite = harness.Suite(options)
            self.assertEqual(suite.close_args()[2:], [action, "--method", backend, str(suite.mountpoint)])

    def test_default_mode_still_requests_the_selected_format_explicitly(self):
        suite = harness.Suite(self.options())
        for action in ["create", "mount", "unmount"]:
            args = suite.args(action, "/owned/path")
            self.assertEqual(args[args.index("--method") + 1], "gocryptfs")
        self.assertEqual(suite.result["detection_mode"], "explicit")

    def test_profile_verification_closes_sqlite_before_unmount(self):
        suite = harness.Suite(self.options())
        (suite.mountpoint / "profile 密碼.bin").write_bytes(suite.payload)
        (suite.mountpoint / "atomic.data").write_bytes(b"initial")
        connection = mock.Mock()
        connection.execute.return_value.fetchone.side_effect = [("ok",), (suite.payload,)]
        with mock.patch.object(harness.sqlite3, "connect", return_value=connection):
            suite.verify()
        connection.close.assert_called_once_with()

    def test_failed_profile_verification_also_closes_sqlite(self):
        suite = harness.Suite(self.options())
        (suite.mountpoint / "profile 密碼.bin").write_bytes(suite.payload)
        connection = mock.Mock()
        connection.execute.return_value.fetchone.return_value = ("corrupt",)
        with mock.patch.object(harness.sqlite3, "connect", return_value=connection):
            with self.assertRaisesRegex(AssertionError, "integrity"):
                suite.verify()
        connection.close.assert_called_once_with()

if __name__ == "__main__":
    unittest.main()
