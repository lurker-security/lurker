from datetime import timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common.records import read_json, sha256_file
from lurker_build.engine.stage import BuildStopped, Stage


class StageControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        recipe = {"timeout_seconds": 60, "assertions": [{"id": "exit", "comparison": "exact", "expected": 0}]}
        self.stage = Stage(self.root, "B04", recipe, utc_text(utc_now() + timedelta(minutes=2)))

    def test_release_deadline_stops_compiler_and_child_only(self):
        compiler = """
import signal, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
def finish(*args):
    print(child.wait(timeout=1), flush=True)
    sys.exit(1)
signal.signal(signal.SIGTERM, finish)
time.sleep(60)
"""
        other = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(60)"])
        try:
            self.stage.deadline = utc_text(utc_now() + timedelta(seconds=2))
            with self.assertRaisesRegex(BuildStopped, "timed out"):
                self.stage.run(lambda stage: stage.operation("compiler", [sys.executable, "-c", compiler],
                                                             self.root, {}))
            self.assertEqual(self.stage.record["status"], "ERROR")
            self.assertEqual(self.stage.retained, [])
            self.assertEqual((self.stage.result_root / "logs/b04-compiler.txt").read_text().strip(), "-15")
            self.assertIsNone(other.poll())
        finally:
            other.kill()
            other.wait()

    def test_verified_exit_and_closed_input(self):
        def launch(stage):
            stage.command("exit", [sys.executable, "-c", "import sys;assert not sys.stdin.read();print('token=hidden')"],
                          self.root, {})
        self.stage.run(launch)
        self.assertEqual(self.stage.record["status"], "PASS")
        self.assertEqual(read_json(self.root / "progress.json"), {
            "stage": "b04", "command": "exit", "detail": "Build · exit", "current": 0, "total": 2})
        log, = self.stage.record["logs"]
        path = self.stage.result_root / log["path"]
        self.assertEqual(sha256_file(path), log["sha256"])
        self.assertEqual(path.read_text(), "token=[redacted]\n")

    def test_active_command_describes_work_instead_of_an_exit(self):
        self.stage.operation("native-build-exit", [sys.executable, "-c", "pass"], self.root, {})
        record = read_json(self.root / "progress.json")
        self.assertEqual(record["detail"], "Build · Compiling")
        self.assertEqual(record["command"], "native-build-exit")

    def test_active_checks_do_not_announce_an_outcome(self):
        for command, detail in (("source-dirty", "Checking for source changes"),
                                ("native-package-valid", "Verifying package"),
                                ("cargo-check-exit", "Running cargo check"),
                                ("cargo-test-exit", "Running cargo test"),
                                ("unittest-exit", "Running script tests")):
            self.stage.operation(command, [sys.executable, "-c", "pass"], self.root, {})
            record = read_json(self.root / "progress.json")
            self.assertEqual(record["command"], command)
            self.assertEqual(record["detail"], "Build · " + detail)

    def test_failed_source_check_names_the_log_in_the_job_inspector(self):
        recipe = {"timeout_seconds": 10,
                  "assertions": [{"id": "cargo-test-exit", "comparison": "exact", "expected": 0}]}
        stage = Stage(self.root, "B02", recipe, self.stage.deadline, stages=("B01", "B02"))
        with self.assertRaisesRegex(BuildStopped, "cargo test.*101.*b02-cargo-test-exit.txt"):
            stage.command("cargo-test-exit", [sys.executable, "-c", "raise SystemExit(101)"], self.root, {})

    def test_macos_progress_uses_actual_release_and_validation_recipes(self):
        from lurker_build.engine import pipeline, validation
        for plan, current, total in ((pipeline.recipes("macos", "1.0.0"), 0, 1),
                                     (validation.recipes("macos", "a" * 64), 2, 3)):
            name = tuple(plan)[current]
            stage = Stage(self.root, name, plan[name], self.stage.deadline, stages=tuple(plan))
            stage.operation("check", [sys.executable, "-c", "pass"], self.root, {})
            record = read_json(self.root / "progress.json")
            self.assertEqual((record["current"], record["total"]), (current, total))

    def test_verified_failure_cannot_be_overwritten(self):
        with self.assertRaises(BuildStopped):
            self.stage.run(lambda stage: stage.check("exit", 17))
        with self.assertRaises(BuildStopped):
            self.stage.check("exit", 0)
        self.assertEqual(self.stage.record["status"], "FAIL")
        self.assertEqual(self.stage.record["checks"][0]["observed"], 17)

    def test_auditor_reason_is_redacted_and_available_without_ssh(self):
        stage = Stage(self.root, "B05", {"timeout_seconds": 10, "assertions": [
            {"id": "native-package-valid", "comparison": "exact", "expected": True}]}, self.stage.deadline)

        def audit(case):
            case.add_evidence("native-package-audit", {"valid": False, "error": "bad mode, token=private"})
            case.check("native-package-valid", False, exit_value=1)

        with self.assertRaisesRegex(BuildStopped, "bad mode"):
            stage.run(audit)
        self.assertEqual(stage.record["status"], "FAIL")
        self.assertNotIn("private", str(stage.record))
        log, = stage.record["logs"]
        self.assertEqual((stage.result_root / log["path"]).read_text(), "bad mode, token=[redacted]")

    def test_mac_distribution_error_reaches_the_coordinator(self):
        recipe = {"assertions": [{"id": "staged-manifest-valid", "expected": True, "comparison": "exact"}]}
        stage = Stage(self.root / "mac", "B04", recipe, self.stage.deadline)
        stage.add_evidence("macos-distribution-result", {"valid": False, "error": "app input changed permissions"})
        with self.assertRaisesRegex(BuildStopped, "app input changed permissions"):
            stage.check("staged-manifest-valid", False, exit_value=1)
        self.assertEqual(stage.stop.status, "FAIL")
        self.assertEqual(stage.record["logs"][0]["path"], "logs/b04-macos-distribution-result.txt")

    def test_native_exit_reports_only_the_redacted_failed_log(self):
        for platform in ("macos", "unix"):
            recipe = {"assertions": [{"id": "native-build-exit", "expected": 0, "comparison": "exact"}]}
            stage = Stage(self.root / platform, "B04", recipe, self.stage.deadline)
            log = stage.add_log("compiler", b"compiler detail, token=private")
            if platform == "macos":
                stage.add_evidence("macos-build-commands", {
                    "veracrypt": {"exit": 1, "logs": {"native.log": log}}})
                log = stage.add_log("native-build-exit", b"")
            with self.assertRaisesRegex(BuildStopped, "exit 1.*compiler detail"):
                stage.check("native-build-exit", 1, exit_value=1, log=log)
            self.assertEqual(stage.stop.status, "FAIL")
            self.assertNotIn("private", str(stage.stop))

    def test_blocked_probe_includes_the_prerequisite_error(self):
        with self.assertRaisesRegex(BuildStopped, "go-runtime-license.*license missing"):
            self.stage.block("setup", {"capability": "go-runtime-license", "error": "license missing"})
        self.assertEqual(self.stage.stop.status, "BLOCKED")

    def test_empty_stage_is_an_error(self):
        with self.assertRaises(BuildStopped):
            self.stage.run(lambda stage: None)
        self.assertEqual(self.stage.record["status"], "ERROR")
