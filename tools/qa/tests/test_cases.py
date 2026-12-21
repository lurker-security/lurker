from datetime import timedelta
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.suites.classification import case_path
from lurker_lab.common.commands import utc_now, utc_text
from test_schema import plan


class CaseExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan = plan()
        self.plan["created"] = utc_text(utc_now())
        self.plan["deadline"] = utc_text(utc_now() + timedelta(minutes=1))
        self.row = self.plan["plan"][0]
        self.recipe = {"assertions": [{"id": "compile", "comparison": "exact", "expected": 0}],
                       "artifact_kind": "none", "timeout_seconds": 10}
        self.row["recipe_sha256"] = hashlib.sha256(json_bytes(self.recipe)).hexdigest()

    def case(self):
        return Case(self.plan, self.row, self.recipe, "1" * 64, self.root / "results", self.root / "work")

    def test_abort_writes_no_claim_steps_or_artifacts(self):
        from lurker_lab.suites.receipts import receipt

        self.plan["schema"] = 3
        case = Case(self.plan, self.row, self.recipe, "1" * 64, self.root / "results",
                    self.root / "work", "2" * 64, aborted=True)
        value = case.run(lambda _: self.fail("a stopped case executed"))
        self.assertFalse(case.work.exists())
        self.assertEqual((value["status"], value["reason"]), ("NOT RUN", "round-aborted"))
        for change in (dict(reason="ok"), dict(started=value["ended"]), dict(steps=[{}]), dict(evidence=["x"]),
                       dict(artifact_sha256="2" * 64), dict(duration_ms=2), dict(cleanup="clean")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                receipt(value | change, self.row, self.plan, "1" * 64, self.recipe["assertions"])

    def test_exclusion_requires_a_frozen_rule_and_no_execution(self):
        from lurker_lab.suites.interfaces.cli_actions import cli_action_recipes
        from lurker_lab.suites.receipts import receipt

        self.plan["schema"] = 3
        recipe = next(r for r in cli_action_recipes("debian") if r["key"].endswith("/gnupg-add"))
        reason = "GnuPG does not have the required option."
        recipe["parameters"]["not_applicable"] = reason
        self.recipe = recipe
        self.row.update(key=recipe["key"], id="A02", assertions=[item["id"] for item in recipe["assertions"]],
                        recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        case = self.case()
        value = case.run(lambda _: self.fail("fixture preparation started"))
        self.assertFalse(case.work.exists())
        self.assertEqual((value["status"], value["started"], value["steps"]), ("NOT APPLICABLE", None, []))
        args = self.row, self.plan, "1" * 64, recipe["assertions"]
        with self.assertRaises(ValueError):
            receipt(value, *args)
        for change in (dict(status="PASS"), dict(steps=[{}]), dict(evidence=["probe.json"]),
                       dict(duration_ms=1), dict(cleanup="retained"), dict(started=value["ended"]),
                       dict(artifact_sha256="a" * 64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                receipt(value | change, *args, exclusion=reason)

    def test_unconfirmed_observer_is_an_error_before_product_comparison(self):
        from lurker_lab.suites.classification import CaseResult, qa_outcome
        self.plan["schema"] = 3
        log = self.root / "observed.log"
        log.write_bytes(b"no outcome")
        inputs = SimpleNamespace(tools={"python": sys.executable}, tools_archive=None, tools_sha256=None)
        for index, method in enumerate(("terminal_operation", "private_json_operation")):
            case = Case(self.plan, self.row, self.recipe, "1"*64, self.root / f"results{index}", self.root / f"work{index}")
            result = dict(status="observer-timeout", retained=True, process={"pid": 1}, guardian={"pid": 2}, log=str(log))
            function = "execute_terminal" if index == 0 else "execute_private_json"
            with patch("lurker_lab.suites.cases." + function, return_value=result):
                record = case.run(lambda c: getattr(c, method)("probe", [], self.root, {}, inputs, *([[], []] if index == 0 else [{}])),
                                  report_script_errors=True)
            self.assertEqual(record["steps"], [])
            self.assertTrue(case.retained)
            self.assertEqual(qa_outcome(CaseResult(self.row["key"], record["status"], record["reason"])).status, "ERROR")

    def test_unconfirmed_qa_cleanup_is_script_error_after_passing_assertions(self):
        self.plan["schema"] = 3
        case = self.case()
        case.check("compile", 0)
        case.cleanup = "unknown"
        self.assertEqual(case.finish()["reason"], "script-error")

    def test_native_command_writes_one_receipt_with_ordered_observations(self):
        case = self.case()
        result = case.run(lambda item: item.command("compile", [sys.executable, "-c", 'print("native command")'],
                                 self.root, {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["steps"][0]["exit"], 0)
        self.assertEqual(read_json(self.root / "results" / case_path(self.row["key"])), result)
        self.assertTrue(result["evidence"])
        self.assertTrue((self.root / "results" / result["steps"][0]["log"]).is_file())
        with self.assertRaisesRegex(ValueError, "terminal receipt"):
            self.case()
        with self.assertRaisesRegex(ValueError, "terminal receipt"):
            case.finish()

    def test_first_failure_is_preserved_and_cannot_be_hidden_by_a_block(self):
        case = self.case()
        with self.assertRaises(CaseFailed):
            case.check("compile", 1)
        with self.assertRaisesRegex(ValueError, "cannot hide"):
            case.block("setup", {"probe": "irrelevant"})
        result = case.finish()
        self.assertEqual((result["status"], result["reason"]), ("FAIL", "assertion"))
        self.assertEqual(result["steps"][0]["observed"], 1)

    def test_script_error_has_a_receipt_and_retains_unresolved_work(self):
        def fail(case):
            case.cleanup = 'unknown'
            raise ValueError('test diagnostic text')

        case = self.case()
        with self.assertRaises(ValueError):
            case.run(fail)
        result = case.run(fail, report_script_errors=True)
        self.assertEqual((result['status'], result['reason'], result['steps']), ('FAIL', 'script-error', []))
        self.assertEqual(result['cleanup'], 'unknown')
        self.assertTrue(case.retained)
        [path] = [name for name in result['evidence'] if name.endswith('-script-error.json')]
        detail = read_json(case.result_root / path)
        self.assertEqual((detail['type'], detail['function'], detail['next_assertion']), ('ValueError', 'fail', 'compile'))
        self.assertNotIn('test diagnostic text', json_bytes(detail).decode())

    def test_script_error_during_cleanup_keeps_the_first_failed_assertion(self):
        def run(case):
            try:
                case.check('compile', 1)
            finally:
                case.cleanup = 'unknown'
                raise OSError('test cleanup error')

        result = self.case().run(run, report_script_errors=True)
        self.assertEqual((result['status'], result['reason']), ('FAIL', 'assertion'))
        self.assertEqual(result['steps'][0]['observed'], 1)
        self.assertTrue(any(path.endswith('-script-error.json') for path in result['evidence']))

    def test_blocked_probe_is_measured_and_empty_pass_is_rejected(self):
        case = self.case()
        result = case.run(lambda item: item.block("setup", {"capability": "native-tool", "available": False}))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIsNone(result["started"])
        self.assertEqual(result["steps"], [])
        self.assertIn("blocked-probe", result["evidence"][0])

    def test_wrong_order_or_empty_pass_never_publishes_a_receipt(self):
        case = self.case()
        with self.assertRaisesRegex(ValueError, "out of order"):
            case.check("other", 0)
        with self.assertRaises(ValueError):
            case.finish()
        self.assertFalse((self.root / "results" / case_path(self.row["key"])).exists())

    def test_passing_case_requires_artifact_and_resolved_cleanup(self):
        self.recipe["artifact_kind"] = "source"
        self.row["recipe_sha256"] = hashlib.sha256(json_bytes(self.recipe)).hexdigest()
        case = self.case()
        case.check("compile", 0)
        with self.assertRaisesRegex(ValueError, "artifact identity"):
            case.finish()
        case.artifact_sha256 = "2" * 64
        case.cleanup = "retained"
        result = case.finish()
        self.assertEqual((result["status"], result["reason"]), ("FAIL", "cleanup"))

    def test_private_work_cannot_be_published_in_the_evidence_root(self):
        with self.assertRaisesRegex(ValueError, "outside the published"):
            Case(self.plan, self.row, self.recipe, "1" * 64, self.root / "results", self.root / "results/work")

    def test_retained_timeout_cannot_be_changed_to_pass_or_blocked(self):
        case = self.case()
        case.retained = [{"kind": "synthetic-timeout", "id": "fixture"}]
        case.cleanup = "unknown"
        with self.assertRaisesRegex(ValueError, "cannot produce a passing"):
            case.check("compile", 0)
        with self.assertRaisesRegex(ValueError, "cannot hide"):
            case.block("setup", {"probe": "unrelated"})
        with self.assertRaises(CaseFailed):
            case.check("compile", None)
        result = case.finish()
        self.assertEqual((result["status"], result["reason"]), ("FAIL", "timeout"))
        self.assertTrue(any("retained-resources" in name for name in result["evidence"]))

    def test_changed_expectation_cannot_launch_an_action_or_publish_a_pass(self):
        case = self.case()
        case.recipe["assertions"][0]["expected"] = 1
        with self.assertRaisesRegex(ValueError, "frozen recipe"):
            case.check("compile", 1)
        marker = self.root / "must-not-exist"
        with self.assertRaisesRegex(ValueError, "frozen recipe"):
            case.command("compile", [sys.executable, "-c", "from pathlib import Path;Path(" + repr(str(marker)) + ").touch()"],
                         self.root, {"HOME": str(self.root), "PATH": "/usr/bin:/bin"})
        self.assertFalse(marker.exists())
        with self.assertRaisesRegex(ValueError, "frozen recipe"):
            case.finish()

    def test_declared_cleanup_preserves_the_first_failed_assertion(self):
        self.recipe["cleanup"] = "restore-initial-installation"
        self.row["recipe_sha256"] = hashlib.sha256(json_bytes(self.recipe)).hexdigest()
        case = self.case()
        with self.assertRaises(CaseFailed):
            case.check("compile", 1)
        result = case.cleanup_operation("restore", [sys.executable, "-c", "print('restored')"],
                                        self.root, {"HOME": str(self.root), "PATH": "/usr/bin:/bin"})
        self.assertEqual(result["exit"], 0)
        self.assertEqual(case.cleanup, "unknown")
        case.cleanup = "clean"  # The adapter must separately verify restored state.
        receipt = case.finish()
        self.assertEqual((receipt["status"], receipt["reason"]), ("FAIL", "assertion"))
        self.assertEqual(len(receipt["steps"]), 1)
        self.assertEqual(receipt["steps"][0]["observed"], 1)
        self.assertTrue(any("cleanup-restore-command" in name for name in receipt["evidence"]))

    def test_cleanup_requires_a_frozen_recipe_and_no_retained_operation(self):
        case = self.case()
        argv = [sys.executable, "-c", "raise SystemExit(0)"]
        with self.assertRaisesRegex(ValueError, "does not declare"):
            case.cleanup_operation("restore", argv, self.root, {})
        case.retained = [{"kind": "fixture-process"}]
        with self.assertRaisesRegex(ValueError, "cannot race"):
            case.cleanup_operation("restore", argv, self.root, {})

    def test_private_terminal_observation_is_bound_to_the_case_evidence(self):
        archive = self.root / "tools.zip"
        packaged = package_tools(archive)
        inputs = SimpleNamespace(tools={"python": sys.executable}, tools_archive=archive, tools_sha256=packaged["sha256"])
        case = self.case()
        code = "import termios;t=open('/dev/tty','r+b',buffering=0);a=termios.tcgetattr(t);a[3]&=~(termios.ECHO|termios.ECHONL);termios.tcsetattr(t,termios.TCSANOW,a);t.write(b'Passphrase: ');value=t.readline();raise SystemExit(0 if len(value)>16 else 1)"
        result = case.terminal_operation("private-terminal", [sys.executable, "-c", code], self.root,
                                         {"HOME": str(self.root), "PATH": "/usr/bin:/bin"}, inputs,
                                         ["Passphrase: "], [b"Native-Case-Fixture-198531"])
        case.check("compile", result["exit"] if result["protocol_valid"] else None,
                   argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"], log=result["published_log"])
        receipt = case.finish()
        self.assertEqual(receipt["status"], "PASS")
        self.assertTrue(any(name.endswith("-private-terminal-terminal.json") for name in receipt["evidence"]))
        self.assertFalse(case.retained)

    def test_retained_protocol_failure_does_not_become_a_deadline_failure(self):
        case = self.case()
        case.retained = [{"kind": "terminal-guardian", "reason": "protocol", "pid": 12345}]
        case.cleanup = "unknown"
        with self.assertRaises(CaseFailed):
            case.check("compile", None)
        self.assertEqual(case.finish()["reason"], "assertion")

    def test_private_file_command_publishes_only_frozen_diagnostic_observations(self):
        self.recipe['parameters'] = {'private_diagnostics': {'private-file': {'reported': 'fixed diagnostic class'}}}
        self.row['recipe_sha256'] = hashlib.sha256(json_bytes(self.recipe)).hexdigest()
        archive = self.root/'tools.zip'
        packaged = package_tools(archive)
        inputs = SimpleNamespace(tools={'python': sys.executable}, tools_archive=archive, tools_sha256=packaged['sha256'])
        secret = b'Private-case-file-fixture-7350912486'
        key = self.root/'private.key'
        key.write_bytes(secret)
        case = self.case()
        code = "import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_text());print('fixed diagnostic class')"
        result = case.private_operation('private-file', [sys.executable, '-c', code, str(key)], self.root,
                                        {'HOME': str(self.root), 'PATH': '/usr/bin:/bin'}, inputs)
        self.assertEqual(result['diagnostics'], {'reported': True})
        case.check('compile', result['exit'] if result['protocol_valid'] else None, log=result['published_log'])
        self.assertEqual(case.finish()['status'], 'PASS')
        for path in case.result_root.rglob('*'):
            if path.is_file():
                self.assertNotIn(secret, path.read_bytes())

    def test_a_changed_private_diagnostic_cannot_launch_an_operation(self):
        self.recipe['parameters'] = {'private_diagnostics': {'private-file': {'reported': 'fixed diagnostic'}}}
        self.row['recipe_sha256'] = hashlib.sha256(json_bytes(self.recipe)).hexdigest()
        case = self.case()
        case.recipe['parameters']['private_diagnostics']['private-file']['reported'] = 'changed diagnostic'
        with self.assertRaisesRegex(ValueError, 'frozen recipe'):
            case.private_operation('private-file', [sys.executable, '-c', 'raise SystemExit(0)'], self.root, {}, None)
        self.assertFalse((case.work/'private-file').exists())


class ScreenshotEvidenceTests(unittest.TestCase):
    def test_only_frozen_owned_images_can_enter_the_report(self):
        from lurker_lab.suites.desktop.screenshots import check_images, encode_png, HEIGHT, WIDTH
        from lurker_lab.suites.macos.macos_desktop_controls import macos_controls_recipe

        recipe = macos_controls_recipe('macos')
        label = recipe["parameters"]["screenshots"][0]
        row = {"key": recipe["key"], "recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest()}
        row["assertions"] = [item["id"] for item in recipe["assertions"]]
        good = encode_png(b"RGBBGR" * (WIDTH * HEIGHT // 2))
        bad = (encode_png(b"RGB" * (WIDTH * HEIGHT)), good + b"extra", good[:-1], b"")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case = Case(plan(), row, recipe, "1" * 64, root / "facts", root / "work")
            for data in bad:
                with self.assertRaises(ValueError):
                    case.add_screenshot(label, data)
            for name in ("password", "../home", "session"):
                with self.assertRaises(ValueError):
                    case.add_screenshot(name, good)
            path = case.add_screenshot(label, good)
            self.assertEqual(case.evidence, [path])
            self.assertEqual((case.result_root / path).read_bytes(), good)
            with self.assertRaises(ValueError):
                case.add_screenshot(label, good)
            bundle = SimpleNamespace(read=lambda name: (case.result_root / name).read_bytes())
            check_images(recipe, {"status": "FAIL", "evidence": [path]}, bundle)
            with self.assertRaises(ValueError):
                check_images(recipe, {"status": "PASS", "evidence": [path]}, bundle)
            with self.assertRaises(ValueError):
                check_images(recipe, {"status": "FAIL", "evidence": ["screenshots/other.png"]}, bundle)
            with self.assertRaises(ValueError):
                check_images(recipe, {"status": "FAIL", "evidence": [path]}, SimpleNamespace(read=lambda name: bad[1]))


if __name__ == "__main__":
    unittest.main()
