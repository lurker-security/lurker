"""Exercise real private command sessions without contacting a build host."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from lurker_build.common.commands import stop_group, utc_now, utc_text
from lurker_build.common.control import ACK, deliver, read
from lurker_build.engine.stage import BuildStopped, Stage

COMMAND = """
import pathlib, time
with pathlib.Path("ticks").open("ab", buffering=0) as log:
    while not pathlib.Path("done").exists():
        log.write(b".")
        time.sleep(0.025)
"""


def wait_for(condition):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        if condition():
            return
        time.sleep(0.025)
    raise AssertionError("worker did not acknowledge the expected change")


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.job = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stage = Stage(
            self.job,
            "B04",
            {"timeout_seconds": 12, "assertions": []},
            utc_text(utc_now() + timedelta(seconds=20)),
        )
        self.pool = self.enterContext(ThreadPoolExecutor(1))
        self.ticks = self.job / "ticks"

    def request(self, sequence, action):
        value = {"sequence": sequence, "action": action}
        deliver(self.job, value)
        if action != "abort":
            wait_for(lambda: read(self.job, ACK) == value)

    def test_mac_denied_escalation_requires_reaping_and_an_absent_group(self):
        for probe, stopped in ((ProcessLookupError(), True), (PermissionError(), False), (None, False)):
            child = Mock(pid=123, returncode=None)
            with (self.subTest(probe=probe), patch("os.getpgid", return_value=child.pid),
                  patch("time.sleep"), patch("os.killpg", side_effect=[None, None, PermissionError(), probe]) as send):
                self.assertEqual(stop_group(child), stopped)
                child.wait.assert_called_once_with(timeout=3)
                self.assertEqual(send.call_args.args, (child.pid, 0))

    def test_pause_resume_abort_while_running_and_no_unrelated_signals(self):
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        future = self.pool.submit(
            self.stage.operation, "compiler", [sys.executable, "-c", COMMAND], self.job, {}
        )
        wait_for(self.ticks.exists)
        self.request(1, "pause")
        before = self.ticks.stat().st_size
        time.sleep(0.35)
        self.assertEqual(before, self.ticks.stat().st_size)
        self.request(2, "resume")
        wait_for(lambda: self.ticks.stat().st_size > before)
        self.request(3, "pause")
        self.request(4, "abort")
        with self.assertRaisesRegex(BuildStopped, "Aborted") as error:
            future.result(timeout=6)
        self.assertEqual(error.exception.status, "ABORTED")
        self.assertFalse(self.stage.retained)
        self.assertIsNone(other.poll())
        with self.assertRaisesRegex(ValueError, "Stale"):
            deliver(self.job, {"sequence": 5, "action": "resume"})

    def test_pause_before_launch_then_resume_the_same_assignment(self):
        deliver(self.job, {"sequence": 1, "action": "pause"})
        future = self.pool.submit(
            self.stage.operation, "compile", [sys.executable, "-c", COMMAND], self.job, {}
        )
        wait_for(lambda: read(self.job, ACK))
        self.assertFalse((self.stage.work / "compile").exists())
        self.request(2, "resume")
        wait_for(self.ticks.exists)
        (self.job / "done").touch()
        self.assertEqual(future.result(timeout=3)["exit"], 0)

    def test_native_wrapper_pauses_its_separate_compiler_session(self):
        wrapper = Path(__file__).resolve().parents[1] / "src/packaging/build-unix.py"
        code = """import runpy, pathlib, sys
module = runpy.run_path(sys.argv[1])
module["execute"].__globals__["ROOT"] = pathlib.Path.cwd()
result = module["execute"]([("compile", [sys.executable, "-c", sys.argv[2]])], pathlib.Path.cwd(), 10, "a"*40)
sys.exit(result["status"] != "built")
"""
        argv = [sys.executable, "-c", code, str(wrapper), COMMAND]
        env = {"LURKER_BUILD_PROGRESS": str(self.job / "progress.json"), "PATH": os.environ["PATH"]}
        future = self.pool.submit(self.stage.operation, "native-build-exit", argv, self.job, env)
        wait_for(self.ticks.exists)
        self.request(1, "pause")
        size = self.ticks.stat().st_size
        time.sleep(0.35)
        self.assertEqual(size, self.ticks.stat().st_size)
        self.request(2, "resume")
        wait_for(lambda: self.ticks.stat().st_size > size)
        (self.job / "done").touch()
        self.assertEqual(future.result(timeout=3)["exit"], 0)

    def test_paused_nested_compiler_is_reaped_on_abort(self):
        scripts = Path(__file__).resolve().parents[1] / "src"
        wrapper = scripts / "packaging/build-unix.py"
        provider = scripts / "backends/build-freebsd-cryptomator.py"
        # The Unix wrapper delegates only this stage. Exercise the real child supervisor
        # with a ticking process in place of the native FreeBSD compiler.
        nested = """import os, pathlib, runpy, signal, sys, time
signal.signal(signal.SIGTERM, signal.default_int_handler)
module = runpy.run_path(sys.argv[1])
from types import SimpleNamespace
module["shutil"].disk_usage = lambda _: SimpleNamespace(free=4 * 1024**3)
root = pathlib.Path.cwd()
control = module["Control"](pathlib.Path(os.environ.pop("LURKER_BUILD_PROGRESS")).parent)
with (root / "process.log").open("wb") as output:
    with module["native_child"]([sys.executable, "-c", sys.argv[2]], root, os.environ, output) as child:
        (root / "pid").write_text(str(child.pid))
        module["supervise"](child, root, root, time.monotonic() + 10, control)
"""
        code = """import pathlib, runpy, signal, sys
signal.signal(signal.SIGTERM, signal.default_int_handler)
module = runpy.run_path(sys.argv[1])
module["execute"].__globals__["ROOT"] = pathlib.Path.cwd()
module["platform"].system = lambda: "FreeBSD"
stages = [("build-cryptomator", [sys.executable, "-c", *sys.argv[2:]])]
result = module["execute"](stages, pathlib.Path.cwd(), 10, "a" * 40)
sys.exit(result["status"] != "built")
"""
        argv = [sys.executable, "-c", code, str(wrapper), nested, str(provider), COMMAND]
        env = {"LURKER_BUILD_PROGRESS": str(self.job / "progress.json"), "PATH": os.environ["PATH"]}
        future = self.pool.submit(self.stage.command, "native-build-exit", argv, self.job, env)
        wait_for(self.ticks.exists)
        pid = int((self.job / "pid").read_text())
        self.request(1, "pause")
        size = self.ticks.stat().st_size
        time.sleep(0.35)
        self.assertEqual(size, self.ticks.stat().st_size)
        self.request(2, "resume")
        wait_for(lambda: self.ticks.stat().st_size > size)
        self.request(3, "pause")
        self.request(4, "abort")
        with self.assertRaisesRegex(BuildStopped, "Aborted"):
            future.result(timeout=6)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse(self.stage.retained)

    def test_wrapper_does_not_launch_another_command_after_operator_abort(self):
        import runpy
        from unittest.mock import patch

        wrapper = Path(__file__).resolve().parents[1] / "src/packaging/build-unix.py"
        execute = runpy.run_path(str(wrapper))["execute"]
        deliver(self.job, {"sequence": 1, "action": "pause"})
        with patch.dict(os.environ, LURKER_BUILD_PROGRESS=str(self.job / "progress.json")):
            task = self.pool.submit(
                execute, [("compile", [sys.executable, "-c", COMMAND])], self.job, 8, "a" * 40
            )
            wait_for(lambda: read(self.job, ACK))
            self.request(2, "abort")
            self.assertEqual(task.result(timeout=3)["status"], "cancelled")
        self.assertFalse(self.ticks.exists())

    def test_pausing_does_not_extend_the_frozen_deadline(self):
        self.stage.deadline = utc_text(utc_now() + timedelta(seconds=1.2))
        deliver(self.job, {"sequence": 1, "action": "pause"})
        with self.assertRaisesRegex(BuildStopped, "deadline"):
            self.stage.guard()

    def test_replayed_or_malformed_requests_cannot_replace_a_newer_intent(self):
        latest = {"sequence": 2, "action": "resume"}
        deliver(self.job, latest)
        deliver(self.job, latest)
        for request in (
            {"sequence": 1, "action": "pause"},
            {"sequence": 3, "action": "kill"},
            {"sequence": True, "action": "abort"},
            {**latest, "pid": 1},
        ):
            with self.assertRaises(ValueError):
                deliver(self.job, request)
        self.assertEqual(read(self.job), latest)
