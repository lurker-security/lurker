"""Local workload controls. No power event or native storage operation."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "checks/powerloss_workload.py"
WORKLOAD = runpy.run_path(str(SCRIPT))


class DurableRecordTests(unittest.TestCase):
    def test_refuse_an_ordinary_directory(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(RuntimeError, "mounted vault"):
                WORKLOAD["application_workload"](Path(root), "control", self.fail)
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_durable_acknowledgement_and_recovery_after_worker_exit(self):
        # Exit the child without closing SQLite, leaving its WAL for the reader.
        code = """
import json, os, runpy, sys
from pathlib import Path
from unittest.mock import patch
def acknowledge(packet):
    print(json.dumps(packet), flush=True)
    os._exit(0)
with patch("os.path.ismount", return_value=True):
    runpy.run_path(sys.argv[1])["application_workload"](Path(sys.argv[2]), "control", acknowledge)
"""
        with tempfile.TemporaryDirectory() as root:
            mount = Path(root) / "test"
            mount.mkdir()
            out = subprocess.check_output([sys.executable, "-ISOB", "-c", code, SCRIPT, mount], timeout=15)
            packet = json.loads(out)
            self.assertEqual(packet["status"], "ready-for-abrupt-poweroff")
            self.assertTrue(packet["sqlite_connection_open"])
            self.assertFalse(packet["global_sync"] or packet["clean_unmount"])
            evidence = Path(root) / "saved"
            records = WORKLOAD["preserve_database"](mount, evidence)
            self.assertGreater(records["profile.sqlite-wal"]["bytes"], 0)
            recovered = WORKLOAD["application_recovery"](mount, packet["sha256"])
            self.assertEqual(recovered["file"]["status"], "passed")
            self.assertEqual(recovered["sqlite"]["status"], "passed")
            self.assertEqual(recovered["sqlite"]["row_ids"], [1])
            for name, record in records.items():
                self.assertEqual(hashlib.sha256((evidence / name).read_bytes()).hexdigest(), record["sha256"])

    def test_capture_refuses_redirected_database(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "profile.sqlite").symlink_to(SCRIPT)
            with self.assertRaises(OSError):
                WORKLOAD["preserve_database"](Path(root), Path(root) / "saved")
