"""Local controls for the real process boundary. No installed product or SSH."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.planning.catalog import assertion, key_for


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def case(self, *, operation="cli-smoke", deadline=60, checkpoint=None, aborted=False):
        key = key_for("debian", "S01")
        recipe = dict(operation=operation, key=key, timeout_seconds=10, artifact_kind="installed",
                      assertions=[assertion("exit", 0), assertion("detached")])
        row = dict(key=key, host="debian", recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=["exit", "detached"])
        plan = dict(schema=3, round="control", deadline=utc_text(utc_now() + timedelta(seconds=deadline)))
        return Case(plan, row, recipe, "f"*64, self.root/"facts", self.root/"work",
                    "c"*64, checkpoint=checkpoint, aborted=aborted)

    def execute(self, procedure, **kwargs):
        case = self.case(**kwargs)
        return case.run(lambda parent: execute_child(parent, procedure), report_script_errors=True)

    def test_host_evaluates_every_observation_from_a_separate_process(self):
        from lurker_lab.common.assertions import compare
        parent = os.getpid()

        def actions(case):
            case.add_evidence("caller", {"pid": os.getpid()})
            log = case.add_log("command", b"exit 0")
            case.check("exit", 0, exit_value=0, log=log)
            case.check("detached", True)

        def evaluate(*args):
            self.assertEqual(os.getpid(), parent)
            return compare(*args)

        with patch("lurker_lab.suites.cases.compare", side_effect=evaluate) as checked:
            result = self.execute(actions)
        self.assertEqual(checked.call_count, 2)
        self.assertEqual(result["status"], "PASS")
        self.assertNotEqual(read_json(self.root/"facts"/result["evidence"][0])["pid"], parent)
        self.assertEqual((self.root/"facts"/result["steps"][0]["log"]).read_bytes(), b"exit 0")

    def test_failed_observation_stops_actions_and_survives_cleanup(self):
        def actions(case):
            try:
                case.check("exit", 0)
                case.check("detached", False)
                (self.root/"unexpected").touch()
            finally:
                case.cleanup = "clean"
        result = self.execute(actions)
        self.assertEqual((result["status"], result["reason"], result["cleanup"]), ("FAIL", "assertion", "clean"))
        self.assertFalse((self.root/"unexpected").exists())

    def test_early_process_exit_preserves_the_passed_prefix(self):
        def actions(case):
            case.check("exit", 0)
            os._exit(91)
        result = self.execute(actions)
        self.assertEqual((result["reason"], result["cleanup"]), ("script-error", "unknown"))
        self.assertEqual([step["id"] for step in result["steps"]], ["exit"])
        self.assertEqual(read_json(self.root/"facts"/result["evidence"][0])["exit"], 91)

    def test_unexpected_exception_does_not_publish_its_message(self):
        def actions(case):
            raise AssertionError("control-secret")
        result = self.execute(actions)
        self.assertEqual(result["reason"], "script-error")
        self.assertNotIn("control-secret", str(result))
        self.assertEqual(read_json(self.root/"facts"/result["evidence"][0])["type"], "AssertionError")
        for path in (self.root/"facts").rglob("*"):
            if path.is_file():
                self.assertNotIn(b"control-secret", path.read_bytes())

    def test_round_deadline_bounds_an_unresponsive_child(self):
        started = time.monotonic()
        result = self.execute(lambda case: time.sleep(30), deadline=0.15)
        self.assertLess(time.monotonic() - started, 6)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["cleanup"], "unknown")

    def test_block_has_an_observed_reason(self):
        result = self.execute(lambda case: case.block("setup", {"missing": "tool"}))
        self.assertEqual((result["status"], result["started"]), ("BLOCKED", None))
        self.assertEqual(read_json(self.root/"facts"/result["evidence"][0]), {"missing": "tool"})

    def test_unstarted_case_allocates_no_child(self):
        with patch("os.fork", side_effect=AssertionError("unexpected child")):
            self.assertEqual(self.execute(None, aborted=True)["status"], "NOT RUN")

    def test_missing_step_cannot_pass(self):
        self.assertEqual(self.execute(lambda case: None)["reason"], "script-error")

    def test_cleanup_error_does_not_replace_a_failed_product_step(self):
        def actions(case):
            try:
                case.check("exit", 1)
            finally:
                case.cleanup = "retained"
                raise OSError("release failed")

        result = self.execute(actions)
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("FAIL", "assertion", "retained"))
        self.assertEqual([step["observed"] for step in result["steps"]], [1])

    def test_reboot_continues_the_same_case_without_repeating_the_prefix(self):
        def stage(case):
            case.check("exit", 0)
            case.cleanup = "unknown"
            raise RebootCasePending({"target": "control"})
        case = self.case(operation="linux-storage-reboot")
        with self.assertRaises(RebootCasePending) as pending:
            execute_child(case, stage)
        self.assertEqual(pending.exception.request, {"target": "control"})
        checkpoint = case.checkpoint()
        self.assertEqual(checkpoint["cleanup"], "unknown")

        def readback(case):
            case.check("detached", True)
            case.cleanup = "clean"
        result = self.execute(readback, operation="linux-storage-reboot", checkpoint=checkpoint)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(result["steps"]), 2)
