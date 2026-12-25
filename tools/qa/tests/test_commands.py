from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.transport.jobs import live_identity
from lurker_lab.common.records import read_json
from lurker_lab.common.commands import command_environment, execute, retained_children, utc_text


class NativeCommandTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}
        self.deadline = utc_text(datetime.now(timezone.utc) + timedelta(minutes=1))

    def run_command(self, code, timeout=10, name="command"):
        return execute([sys.executable, "-c", code], self.root, self.environment,
                       self.root / name, timeout, self.deadline)

    def test_native_exit_output_and_environment_are_recorded_without_shell_evaluation(self):
        result = self.run_command('import os; print(os.environ["LC_ALL"]); print("literal $(id)"); raise SystemExit(7)')
        self.assertEqual(result["exit"], 7)
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result["retained"])
        self.assertEqual(Path(result["log"]).read_text(), "C\nliteral $(id)\n")
        self.assertEqual(read_json(self.root / "command/intent.json")["environment"]["TZ"], "UTC")
        self.assertNotIn("SSH_AUTH_SOCK", read_json(self.root / "command/intent.json")["environment"])
        with self.assertRaises(FileExistsError):
            self.run_command('print("must not execute again")')

    def test_timeout_retains_the_same_live_process_and_does_not_restart_it(self):
        with patch.dict(os.environ,{'TZ':'Pacific/Honolulu'}):
            result = self.run_command('import time; print("started",flush=True); time.sleep(30)', timeout=1)
        identity = result["process"]
        try:
            self.assertEqual(result["status"], "timeout")
            self.assertIsNone(result["exit"])
            self.assertTrue(result["retained"])
            self.assertEqual(identity['signature_tz'],'UTC')
            self.assertTrue(live_identity(identity))
            self.assertIn(identity, retained_children())
            self.assertIn("started", Path(result["log"]).read_text())
            with self.assertRaises(FileExistsError):
                self.run_command('print("replacement")')
        finally:
            # This disposable test owns this synthetic sleeper, not a product resource.
            if live_identity(identity):
                os.kill(identity["pid"], signal.SIGTERM)
            deadline = time.monotonic() + 5
            while identity in retained_children() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertNotIn(identity, retained_children())

    def test_openbsd_memory_failure_preserves_a_clean_checkout_for_the_next_case(self):
        git = shutil.which("git")
        checkout = self.root / "checkout"
        checkout.mkdir()
        subprocess.run([git, "init", "-q", str(checkout)], check=True)
        previous_limits = resource.getrlimit(resource.RLIMIT_CORE)
        simulated_compiler = """\
from pathlib import Path
import resource

if resource.getrlimit(resource.RLIMIT_CORE) != (0, 0):
    Path("rustc.core").touch()
print("rustc-LLVM ERROR: out of memory", flush=True)
raise SystemExit(101)
"""
        argv = [sys.executable, "-c", simulated_compiler]
        with patch("lurker_lab.common.commands.platform.system", return_value="OpenBSD"):
            failure = execute(argv, checkout, self.environment, self.root / "cargo-test", 10, self.deadline)
            next_case = execute([git, "status", "--porcelain", "--untracked-files=all"], checkout,
                                self.environment, self.root / "source-check", 10, self.deadline)
        self.assertEqual((failure["exit"], failure["retained"], failure["argv"]), (101, False, argv))
        self.assertIn("out of memory", Path(failure["log"]).read_text())
        self.assertEqual(next_case["exit"], 0)
        self.assertEqual(Path(next_case["log"]).read_bytes(), b"")
        self.assertEqual(resource.getrlimit(resource.RLIMIT_CORE), previous_limits)

    def test_expired_round_does_not_launch(self):
        self.deadline = "2000-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "deadline has passed"):
            self.run_command('print("late")')
        self.assertFalse((self.root / "command").exists())

    def test_unapproved_environment_does_not_launch(self):
        self.environment["MODEL_API_KEY"] = "not-an-allowed-build-variable"
        with self.assertRaisesRegex(ValueError, "unapproved variable MODEL_API_KEY") as error:
            self.run_command('print("forbidden")')
        self.assertNotIn(self.environment["MODEL_API_KEY"], str(error.exception))
        self.assertFalse((self.root / "command").exists())

    def test_only_build_commands_accept_toolchain_overrides(self):
        for name in ("CC", "RUSTFLAGS", "CARGO_HOME", "JAVA_HOME", "LURKER_BUILD_PROGRESS"):
            inputs = self.environment | {name: "build-only"}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                command_environment(inputs)
            self.assertEqual(command_environment(inputs, build=True)[name], "build-only")
        for build in (False, True):
            for inputs in ({"PATH": None}, {"HOME": "bad\x00path"}, {"LURKER_FEATURE_RECEIPTS": "/tmp"}):
                with self.subTest(build=build, inputs=inputs), self.assertRaises(ValueError):
                    command_environment(inputs, build=build)

    def test_control_record_is_delivered_without_persisting_its_contents(self):
        data = b"private-control-nonce-" * 10000
        code = "import sys;data=sys.stdin.buffer.read();assert len(data)==" + str(len(data)) + ";print('control accepted')"
        result = execute([sys.executable, "-c", code], self.root, self.environment, self.root / "control", 10,
                         self.deadline, control_input=data)
        self.assertEqual(result["exit"], 0)
        self.assertEqual(Path(result["log"]).read_text(), "control accepted\n")
        intent = read_json(self.root / "control/intent.json")
        self.assertEqual(intent["stdin"], "private-control-pipe")
        for path in (self.root / "control").iterdir():
            if path.is_file():
                self.assertNotIn(b"private-control-nonce-", path.read_bytes())


if __name__ == "__main__":
    unittest.main()
