import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[2] / "src/lurker_lab/suites/native/sqlite_writer.py"
SPEC = importlib.util.spec_from_file_location("folder_crash", SOURCE)
CRASH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CRASH)


class SQLiteWriterTests(unittest.TestCase):
    def test_writer_refuses_the_old_case_command(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(SOURCE), "lurker", "cryfs"],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--sqlite-worker", result.stderr)

    def test_worker_admits_only_the_private_mounted_fixture_in_an_assigned_root(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        parent = work / "lurker-folder-crash-cryfs-a12_"
        parent.mkdir(mode=0o700)
        mount = parent / "mounted vault"
        mount.mkdir(mode=0o700)
        self.assertEqual(CRASH.private_work_root(work), work)
        with self.assertRaisesRegex(ValueError, "mounted disposable folder vault"):
            CRASH.sqlite_worker_mount(mount)
        with patch("os.path.ismount", return_value=True), patch.object(Path, "cwd", return_value=mount):
            self.assertEqual(CRASH.sqlite_worker_mount(mount), Path("."))
            parent.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "must have mode 0700"):
                CRASH.sqlite_worker_mount(mount)

    def test_writer_uses_the_executor_mount_under_the_login_home(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        parent = root / ".lurker-test" / ("a" * 24)
        parent.mkdir(mode=0o700, parents=True)
        mount = parent / "mounted vault"
        mount.mkdir(mode=0o700)
        with patch("os.path.ismount", return_value=True):
            with self.assertRaisesRegex(ValueError, "mounted disposable folder vault"):
                CRASH.sqlite_worker_mount(mount)
            with patch.object(Path, "cwd", return_value=mount):
                self.assertEqual(CRASH.sqlite_worker_mount(mount), Path("."))
