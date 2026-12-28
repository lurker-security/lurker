from contextlib import redirect_stdout
import io
import json
import os
import signal
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common.console import Output, cause, operation


class Terminal(io.StringIO):
    def isatty(self):
        return True


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_final_summary_names_every_host_and_cannot_end_in_false_success(self):
        stream = io.StringIO()
        with redirect_stdout(stream), operation(self.root, "Setup", ["macos", "freebsd", "netbsd"]) as output:
            output.record("macos", {"status": "ready", "checks": [{"status": "ready"}] * 67})
            output.record("freebsd", {"status": "failed", "reason": "Connection reset by peer"})
            output.record("netbsd", {"status": "blocked", "reason": "Host lock held by setup-1"})
            output.note("ERROR", "Download failed. Connection reset by peer.", "freebsd")
            output.finish()
        for text in (stream.getvalue(), (self.root / "summary.log").read_text()):
            self.assertTrue(text.rstrip().endswith("SETUP FAILED — 1 ready, 1 blocked, 1 failed"))
            self.assertIn("FreeBSD", text)
            self.assertIn("ERRORS, WARNINGS AND NOTES", text)
            self.assertNotIn("\x1b", text)
        self.assertIn("67", (self.root / "hosts/macos/host.log").read_text())
        self.assertIn("Connection reset", (self.root / "process.log").read_text())

    def test_native_receipts_leave_the_diagnostic_visible_in_each_host_log(self):
        record = {"host": "debian", "status": "FAIL", "problem": "compiler failed",
                  "stages": [{"stage": "B04", "status": "FAIL",
                              "checks": [{"status": "PASS"}, {"status": "FAIL", "observed": "x" * 100000}]}]}
        with operation(self.root, "Build", ["debian"], json_mode=True) as output:
            output.detail("debian", "fatal error in source")
            output.record("debian", record)
            output.finish()
        host = (self.root / "hosts/debian/host.log").read_text()
        self.assertLess(len(host), 1024)
        self.assertIn("fatal error in source", host)
        self.assertIn("B04  FAIL  1/2 checks passed", host)
        self.assertIn("compiler failed", host)
        self.assertIn("x" * 100000, (self.root / "process.log").read_text())

    def test_log_and_state_mask_credentials_before_persistence(self):
        with redirect_stdout(io.StringIO()), operation(self.root, "Build", ["debian"]) as output:
            output.progress("debian", "https://name:private@example.org token=private")
            output.detail("debian", "Authorization: Bearer private\n" + '{"secret": "a private value"}')
            output.finish()
        for name in ("process.log", "hosts/debian/host.log", "hosts/debian/state.json"):
            value = (self.root / name).read_text()
            self.assertNotIn("private", value)
            self.assertIn("[redacted]", value)

    def test_colour_and_inline_updates_are_confined_to_the_terminal(self):
        stream = Terminal()
        with patch.dict(os.environ, {"TERM": "xterm"}), patch.dict(os.environ, clear=False), redirect_stdout(stream):
            with patch.dict(os.environ, {key: value for key, value in os.environ.items() if key != "NO_COLOR"}, clear=True):
                with operation(self.root, "Build", ["debian"]) as output:
                    output.progress("debian", "Build · compiling", current=1, total=2)
                    with output.lock:
                        output._draw()
                        output._draw()
                    output.record("debian", {"status": "PASS"})
                    output.finish()
        self.assertIn("\x1b[", stream.getvalue())
        self.assertIn("HOST", stream.getvalue())
        self.assertIn("━", stream.getvalue())
        for path in self.root.rglob("*.log"):
            self.assertNotIn("\x1b", path.read_text())

    def test_interrupt_produces_a_saved_summary(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            with operation(self.root, "Setup", ["debian", "freebsd"]) as output:
                output.record("debian", {"status": "ready"})
                raise KeyboardInterrupt
        summary = (self.root / "summary.log").read_text()
        self.assertIn("INTERRUPTED", summary)
        self.assertIn("FreeBSD", summary)

    def test_sigterm_saves_the_partial_summary_and_restores_the_handler(self):
        original = signal.getsignal(signal.SIGTERM)
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            with operation(self.root, "Setup", ["debian"]):
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertEqual(stopped.exception.code, 143)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original)
        self.assertIn("Remote workers can still be running", (self.root / "summary.log").read_text())

    def test_sigint_saves_a_summary_before_unwinding_waiting_workers(self):
        original = signal.getsignal(signal.SIGINT)
        with redirect_stdout(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            with operation(self.root, "Setup", ["debian"]):
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
        self.assertEqual(signal.getsignal(signal.SIGINT), original)
        self.assertIn("INTERRUPTED", (self.root / "summary.log").read_text())

    def test_progress_remains_visible_when_colour_is_disabled(self):
        stream = Terminal()
        with patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}), redirect_stdout(stream):
            with operation(self.root, "Doctor", ["debian"]) as output:
                output.stage("Check hosts", 1, 2)
                with output.lock:
                    output._draw()
                output.record("debian", {"status": "ready"})
                output.finish()
        self.assertIn("━", stream.getvalue())
        self.assertIn("·", stream.getvalue())
        self.assertNotIn("\x1b[36m", stream.getvalue())

    def test_json_stdout_stays_valid_and_success_checks_do_not_scroll(self):
        stream = io.StringIO()
        with redirect_stdout(stream), operation(self.root, "Doctor", ["debian"], json_mode=True) as output:
            output.record("debian", {"status": "ready", "checks": [{"name": "private successful check", "status": "ready"}]})
            output.finish()
            print(json.dumps({"status": "ready"}))
        self.assertEqual(json.loads(stream.getvalue()), {"status": "ready"})
        self.assertNotIn("private successful check", (self.root / "summary.log").read_text())
        self.assertIn("private successful check", (self.root / "hosts/debian/host.log").read_text())

    def test_raw_command_dump_is_replaced_by_the_useful_error(self):
        message = "command failed: [huge command]\nTraceback\nKeyError: 'getgrgid(): gid not found: 1000'"
        self.assertEqual(cause(message), "Operating-system group 1000 does not exist.")

    def test_readable_multiline_failures_keep_the_task_and_cause(self):
        message = "Package setup failed during Install packages.\nPackage curl was not found.\nDetailed log /operation/ansible.log"
        self.assertEqual(cause(message), message)
        with redirect_stdout(io.StringIO()), operation(self.root, "Setup", ["debian"]) as output:
            output.record("debian", {"status": "failed", "reason": message})
            output.finish()
        summary = (self.root / "summary.log").read_text()
        self.assertIn("Package curl was not found.", summary)
        self.assertIn("Detailed log /operation/ansible.log", summary)

    def test_local_logs_are_collected_in_full_without_repeating_bytes(self):
        source = self.root / "ansible.log"
        source.write_text("TASK [Install packages]\n" + "x" * (300 * 1024))
        with redirect_stdout(io.StringIO()), operation(self.root / "out", "Setup", ["debian"]) as output:
            output.watch("debian", source)
            with output.lock:
                output._local_logs()
            output.record("debian", {"status": "ready"})
            output.finish()
        log = (self.root / "out/hosts/debian/host.log").read_text()
        self.assertEqual(log.count("x"), 300 * 1024)
        self.assertEqual(log.count("TASK [Install packages]"), 1)


if __name__ == "__main__":
    unittest.main()
