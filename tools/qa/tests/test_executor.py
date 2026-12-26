"""Local controls for the real process boundary. No installed product or SSH."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case, matches_recipe
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.storage_inventory import ADAPTERS


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def case(self, *, operation="cli-smoke", deadline=60, checkpoint=None, aborted=False, detached=True, cleanup=None):
        key = key_for("debian", "S01")
        recipe = dict(operation=operation, key=key, timeout_seconds=10, artifact_kind="installed",
                      assertions=[assertion("exit", 0), assertion("detached", detached)])
        if cleanup:
            recipe["cleanup"] = cleanup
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
            self.assertEqual(case.recipe["assertions"], [{"id": "exit"}, {"id": "detached"}])
            case.add_evidence("caller", {"pid": os.getpid()})
            log = case.add_log("command", b"exit 0")
            case.check("exit", 0, exit_value=0, log=log)
            self.assertEqual(case.steps, [{"id": "exit", "status": "PASS"}])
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

    def test_child_admission_checks_the_original_rules_and_input_identity(self):
        case = self.case()
        def actions(child):
            self.assertTrue(matches_recipe(child, case.recipe))
            changed = case.recipe | {"assertions": [assertion("exit", 1), assertion("detached", True)]}
            self.assertFalse(matches_recipe(child, changed))
            child.check("exit", 0)
            child.recipe["timeout_seconds"] += 1
            with self.assertRaises(ValueError):
                child.check("detached", True)
            child.recipe["timeout_seconds"] -= 1
            child.check("detached", True)

        self.assertEqual(case.run(lambda parent: execute_child(parent, actions))["status"], "PASS")

    def test_executor_binds_the_installed_product_before_starting_the_case(self):
        case = self.case()
        case.artifact_sha256 = None
        context = {"state": {"installed": {"sha256": "5"*64}}}

        def actions(child):
            child.check("exit", 0 if child.artifact_sha256 == "5"*64 else 1)
            child.artifact_sha256 = "4"*64
            child.check("detached", True)

        receipt = case.run(lambda parent: execute_child(parent, actions, context=context))
        self.assertEqual((receipt["status"], receipt["artifact_sha256"]), ("PASS", "5"*64))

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

    def test_unmount_requires_native_absence_on_both_platforms(self):
        root = self.root
        table = "1 0 0:1 / / rw - tmpfs tmpfs rw\n"
        mounted = table + "2 1 0:2 / /point rw - fuse.cryfs vault rw\n"
        detached = {"mounted": False, "sessions": 0}
        for system in ("Linux", "FreeBSD"):
            for index, (present, sessions, verdict) in enumerate((
                (False, [], "PASS"), (True, [], "FAIL"), (False, [{}], "FAIL"), (None, [], "FAIL"),
            )):
                self.root = root / system / str(index)

                def actions(case):
                    case.check("exit", 0, argv=["lurker", "unmount", "/vault"], exit_value=0)
                    probe = Mock()
                    probe.mount_present.return_value = present
                    if present is None:
                        probe.mount_present.side_effect = OSError()
                    try:
                        with (patch.object(Path, "read_text", return_value={None: "", False: table, True: mounted}[present]),
                              patch("lurker_lab.suites.storage.storage_inventory.case_sessions", return_value=sessions)):
                            case.check("detached", ADAPTERS[system].directory_state("/vault", "/point", probe))
                    finally:
                        case.cleanup = "clean"

                with self.subTest(system=system, present=present, sessions=sessions):
                    result = self.execute(actions, detached=detached)
                    self.assertEqual((result["status"], result["cleanup"]), (verdict, "clean"))
                    self.assertEqual(result["steps"][0]["exit"], 0)
                    if present is None:
                        self.assertEqual(result["reason"], "script-error")
                    else:
                        self.assertEqual(result["steps"][-1]["observed"],
                                         {"mounted": present, "sessions": len(sessions)})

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

    def test_native_adapter_keeps_handles_and_runs_commands_in_one_child(self):
        parent = os.getpid()
        seen = []

        def adapter(case):
            self.assertEqual(os.getpid(), parent)
            for label in ("first", "second"):
                argv = [sys.executable, "-I", "-c", "import sys,os; print(os.getppid(),sys.stdin.buffer.read().hex())"]
                result = case.operation(label, argv, case.work, {}, control_input=b"\xff\x00")
                pid, data = Path(result["log"]).read_text().split()
                self.assertEqual(data, "ff00")
                seen.append(int(pid))
            case.check("exit", result["exit"])
            case.check("detached", True)
            case.cleanup = "clean"

        result = self.execute(adapter, cleanup="release-owned-storage")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(set(seen)), 1)
        self.assertNotEqual(seen[0], parent)

    def test_native_adapter_records_only_its_assigned_session(self):
        case = self.case(cleanup="release-owned-storage")
        cli = self.root / "cli"
        cli.write_text("#!/bin/sh\nexit 0\n")
        cli.chmod(0o700)
        context = {"state": {"installed": {"path": str(cli), "sha256": case.artifact_sha256}}}
        source, point = str(case.work / "vault"), str(case.work / "point")

        def adapter(current):
            journal = case.work / "resources.json"
            current.operation("foreign", [str(cli), "mount", "/other", "/unrelated"], case.work, {})
            self.assertNotIn("sessions", read_json(journal))
            current.operation("mount", [str(cli), "mount", source, point], case.work, {})
            session = read_json(journal)["sessions"][0]
            self.assertEqual((session["source"], session["mountpoint"], session["status"]), (source, point, "open"))
            current.operation("other", [str(cli), "close", "/unrelated"], case.work, {})
            self.assertEqual(read_json(journal)["sessions"][0], session)
            current.command("exit", [str(cli), "close", point], case.work, {})
            current.check("detached", read_json(journal)["sessions"][0]["status"] == "closed")
            current.cleanup = "clean"

        with patch("lurker_lab.suites.storage.storage_inventory.source_tracking", return_value={"state": "absent"}):
            result = case.run(lambda parent: execute_child(parent, adapter, context=context))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(read_json(case.work / "resources.json")["sessions"][0]["status"], "released")

    def test_adapter_cannot_remove_a_replacement_private_root(self):
        from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories

        def adapter(case):
            [payload] = grant_directories(case, "payload")
            payload.rename(case.work / "moved")
            payload.mkdir(mode=0o700)
            (payload / "other").touch()
            case.check("exit", 0)
            clean = cleanup_private_trees(case)["clean"]
            case.cleanup = "clean" if clean else "retained"
            case.check("detached", clean)

        native = self.case(cleanup="release-owned-storage")
        result = native.run(lambda case: execute_child(case, adapter), report_script_errors=True)
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "retained"))
        self.assertTrue((native.work / "payload/other").exists())

    def test_a_released_directory_does_not_regain_ownership_when_the_inode_returns(self):
        from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, grant_directories

        def adapter(case):
            [payload] = grant_directories(case, "payload")
            moved = payload.rename(case.work / "moved")
            case.check("exit", 0)
            case.check("detached", cleanup_private_trees(case)["clean"])
            case.cleanup = "clean"
            (moved / "other").touch()
            moved.rename(payload)

        native = self.case(cleanup="release-owned-storage")
        result = native.run(lambda case: execute_child(case, adapter), report_script_errors=True)
        self.assertTrue((native.work / "payload/other").exists())
        self.assertEqual(result["cleanup"], "retained")

    def test_native_adapter_terminal_keeps_credentials_out_of_all_records(self):
        from lurker_lab.common.source import package_tools

        archive = self.root / "tools.zip"
        inputs = SimpleNamespace(tools={"python": sys.executable}, tools_archive=archive,
                                 tools_sha256=package_tools(archive)["sha256"])
        secret = b"private-control-credential"

        def adapter(case):
            program = ("import sys,termios; f=termios.tcgetattr(0); f[3]&=~termios.ECHO; "
                       "termios.tcsetattr(0,termios.TCSANOW,f); print('Passphrase: ',end='',flush=True); "
                       "v=input(); sys.exit(0 if len(v)==26 else 1)")
            result = case.private_terminal_operation("test", [sys.executable, "-I", "-c", program],
                                                     case.work, {}, inputs, ["Passphrase: "], [secret])
            case.check("exit", result["exit"])
            case.check("detached", result["protocol_valid"])
            case.cleanup = "clean"

        result = self.execute(adapter, cleanup="release-owned-storage")
        self.assertEqual(result["status"], "PASS")
        for root in ("work", "facts"):
            for path in (self.root / root).rglob("*"):
                if path.is_file():
                    self.assertNotIn(secret, path.read_bytes())

    def test_unexpected_command_child_exit_preserves_the_grant(self):
        def adapter(case):
            case.command("exit", [sys.executable, "-V"], case.work, {})

        with patch("lurker_lab.suites.executor.execute", side_effect=lambda *a, **kw: os._exit(3)):
            result = self.execute(adapter, cleanup="release-owned-storage")
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "unknown"))
        self.assertTrue(any(name.endswith("-retained-resources.json") for name in result["evidence"]))

    def test_reboot_continues_the_same_case_without_repeating_the_prefix(self):
        from lurker_lab.suites.interfaces.private_cleanup import grant_directories

        def stage(case):
            [inputs] = grant_directories(case, "storage-inputs")
            (inputs / "pinned").touch()
            case.check("exit", 0)
            case.cleanup = "unknown"
            raise RebootCasePending({"target": "control"})
        case = self.case(operation="linux-storage-reboot", cleanup="release-owned-storage")
        with self.assertRaises(RebootCasePending) as pending:
            execute_child(case, stage)
        self.assertEqual(pending.exception.request, {"target": "control"})
        checkpoint = case.checkpoint()
        self.assertEqual(checkpoint["cleanup"], "unknown")

        def readback(case):
            self.assertTrue((case.work / "storage-inputs/pinned").exists())
            case.check("detached", True)
            case.cleanup = "clean"
        result = self.execute(readback, operation="linux-storage-reboot", cleanup="release-owned-storage", checkpoint=checkpoint)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(result["steps"]), 2)
        self.assertFalse((case.work / "storage-inputs").exists())
