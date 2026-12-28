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

from lurker_build.common.commands import utc_now, utc_text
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
