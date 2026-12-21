import importlib.util
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[2] / "cases/test-folder-crash.py"
SPEC = importlib.util.spec_from_file_location("folder_crash", SOURCE)
CRASH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CRASH)


class FolderCrashCloseTests(unittest.TestCase):
    def test_session_directory_uses_the_installed_cli_runtime_and_requires_a_private_root(self):
        with (patch("os.geteuid", return_value=1001), patch("os.path.lexists") as exists,
              patch.object(CRASH, "private_work_root", side_effect=lambda path: path) as check):
            for present, expected in ((True, "/run/lurker-run/1001/folders"),
                                      (False, "/tmp/lurker/1001/lurker-run/folders")):
                exists.return_value = present
                self.assertEqual(CRASH.session_directory(), Path(expected))
                exists.assert_called_with(Path("/run/lurker-run"))
                check.assert_called_with(Path(expected))

    def test_optimized_python_refuses_a_reused_pid_before_opening_a_descriptor(self):
        script = """
import runpy
import sys
from unittest.mock import patch

script = runpy.run_path(sys.argv[1])
with patch('os.pidfd_open', create=True, side_effect=RuntimeError('PID was admitted')):
    with patch.dict(script['kill_recorded_daemon'].__globals__,
                    proc_identity=lambda pid: {'birth': 'new', 'uids': [0] * 4}):
        try:
            script['kill_recorded_daemon']({'process': {'pid': 98765, 'birth': 'old'}})
        except ValueError as error:
            print(error)
        else:
            raise SystemExit('reused PID was admitted')
"""
        result = subprocess.run([sys.executable, "-O", "-c", script, str(SOURCE)],
                                capture_output=True, text=True, check=True)
        self.assertIn("Recorded backend identity changed", result.stdout)

    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.session = base / "session-case" / "session.json"
        self.archive = base / "failed-session-case"
        self.record = {"backend": "cryfs", "source": str(base / "encrypted vault"),
                       "source_identity": {"device": 2, "inode": 55}, "mount_identity": "kernel mount row",
                       "mountpoint": str(base / "mounted vault"), "process": {"pid": 25000, "birth": "13"}}
        self.failure = subprocess.CompletedProcess([], 1, "", "Directory backend close failed. signal Some(9)")

    def test_requires_an_explicit_close_error_and_the_original_detached_mount(self):
        for outcome in (subprocess.CompletedProcess([], 0, "", ""),
                        subprocess.CompletedProcess([], 1, "", "Unrelated diagnostic")):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(ValueError, "abnormal backend exit"):
                CRASH.verify_failed_close(outcome, self.session, self.record, [])
        with self.assertRaisesRegex(ValueError, "original mount remains"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [self.record["mount_identity"]])

    def test_checks_the_reported_signal_and_runtime_removal(self):
        receipt = CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.assertEqual(receipt["backend_exit_signal"], signal.SIGKILL)
        self.assertEqual(receipt["backend_terminal_result"], "signaled")
        self.failure.stderr = "Directory backend close failed. signal None"
        with self.assertRaisesRegex(ValueError, "assigned SIGKILL"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.archive.mkdir()
        with self.assertRaisesRegex(ValueError, "original session"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])

    def test_reports_a_missing_result_only_when_the_close_explains_it(self):
        self.failure.stderr = "Directory backend close failed."
        with self.assertRaisesRegex(ValueError, "explain the missing"):
            CRASH.verify_failed_close(self.failure, self.session, self.record, [])
        self.failure.stderr += " Backend exit result is unavailable."
        self.assertEqual(CRASH.verify_failed_close(self.failure, self.session, self.record, [])[
            "backend_terminal_result"], "unavailable")

    def test_worker_admits_only_the_private_mounted_fixture_in_an_assigned_root(self):
        work = self.archive.parent.resolve()
        parent = work / "lurker-folder-crash-cryfs-a12_"
        parent.mkdir(mode=0o700)
        mount = parent / "mounted vault"
        mount.mkdir(mode=0o700)
        self.assertEqual(CRASH.private_work_root(work), work)
        with self.assertRaisesRegex(ValueError, "mounted disposable folder vault"):
            CRASH.sqlite_worker_mount(mount)
        with patch("os.path.ismount", return_value=True):
            self.assertEqual(CRASH.sqlite_worker_mount(mount), mount)
            parent.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "must have mode 0700"):
                CRASH.sqlite_worker_mount(mount)

    def test_saves_committed_bytes_without_opening_transient_shared_memory(self):
        base = self.archive.parent
        mount = base / "mounted vault"
        mount.mkdir()
        (mount / "profile.sqlite").write_bytes(b"database")
        (mount / "profile.sqlite-wal").write_bytes(b"committed write")
        shared_memory = mount / "profile.sqlite-shm"
        shared_memory.touch()
        copyfile = CRASH.shutil.copyfile

        def copy_committed_file(source, target):
            if source == shared_memory:
                raise OSError("cannot read shared memory after the worker exits")
            return copyfile(source, target)

        evidence = base / "evidence"
        with patch.object(CRASH.shutil, "copyfile", side_effect=copy_committed_file):
            CRASH.save_committed_database(mount, evidence)
        self.assertEqual({path.name: path.read_bytes() for path in evidence.iterdir()},
                         {"profile.sqlite": b"database", "profile.sqlite-wal": b"committed write"})
        self.assertTrue(shared_memory.exists())
