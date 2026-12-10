import importlib.util
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "test-folder-crash.py"
SPEC = importlib.util.spec_from_file_location("folder_crash", SOURCE)
CRASH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CRASH)


class FolderCrashCloseTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.session = base / "session-case" / "session.json"
        self.archive = base / "failed-session-case"
        self.archive.mkdir()
        self.record = {"backend": "cryfs", "source": str(base / "encrypted vault"),
                       "source_identity": {"device": 2, "inode": 55}, "mount_identity": "kernel mount row",
                       "mountpoint": str(base / "mounted vault"), "process": {"pid": 25000, "birth": "13"}}
        self.save_session(self.record | {"mount_identity": None})
        self.terminal = self.archive / "backend-result.json"
        self.terminal.write_text(json.dumps({"code": None, "signal": signal.SIGKILL}))
        self.failure = subprocess.CompletedProcess([], 1, "", "Filesystem detached, but backend close failed.")

    def save_session(self, record):
        (self.archive / "session.json").write_text(json.dumps(record))

    def test_requires_an_explicit_close_error_and_the_original_detached_mount(self):
        for outcome in (subprocess.CompletedProcess([], 0, "", ""),
                        subprocess.CompletedProcess([], 1, "", "Unrelated diagnostic")):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(ValueError, "abnormal backend exit"):
                CRASH.verify_failed_close(outcome, self.session, self.record, [])
        with self.assertRaisesRegex(ValueError, "original mount remains"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [self.record["mount_identity"]])

    def test_checks_the_original_process_and_its_archived_signal(self):
        receipt = CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.assertEqual(receipt["backend_exit_signal"], signal.SIGKILL)
        self.assertEqual(receipt["backend_terminal_result"], "signaled")
        self.terminal.write_text(json.dumps({"code": 0, "signal": None}))
        with self.assertRaisesRegex(ValueError, "assigned SIGKILL"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.save_session(self.record | {"process": {"pid": 25000, "birth": "14"}})
        with self.assertRaisesRegex(ValueError, "original session"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])

    def test_reports_a_missing_result_only_when_the_close_explains_it(self):
        self.terminal.unlink()
        with self.assertRaisesRegex(ValueError, "explain the missing"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.failure.stderr += " Backend exit result is unavailable."
        self.assertEqual(CRASH.verify_failed_close(self.failure, self.session, self.record, [])[
            "backend_terminal_result"], "unavailable")
