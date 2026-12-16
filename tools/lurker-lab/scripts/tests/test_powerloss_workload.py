"""Local workload controls. No power event or native storage operation."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "qa" / "cases/powerloss_workload.py"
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

    def test_power_cut_records_database_recovery_even_when_the_file_is_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            mountpoint = Path(directory)
            payload = b"acknowledged payload"
            digest = hashlib.sha256(payload).hexdigest()
            with closing(sqlite3.connect(mountpoint / "profile.sqlite")) as connection:
                connection.execute("CREATE TABLE committed (id INTEGER PRIMARY KEY, value BLOB)")
                connection.execute("INSERT INTO committed VALUES (1, ?)", (payload,))
                connection.commit()
            recovered = WORKLOAD["application_recovery"](mountpoint, digest)
            self.assertEqual(recovered["file"]["status"], "failed")
            self.assertEqual(recovered["sqlite"]["status"], "passed")
            self.assertEqual(recovered["sqlite"]["row_sha256"], digest)
            self.assertEqual(recovered["sqlite"]["row_ids"], [1])

    def test_power_cut_records_a_recovered_file_and_a_missing_database(self):
        with tempfile.TemporaryDirectory() as directory:
            mountpoint = Path(directory)
            payload = b"acknowledged payload"
            (mountpoint / "durable record").write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            recovered = WORKLOAD["application_recovery"](mountpoint, digest)
            self.assertEqual(recovered["file"], {"status": "passed", "sha256": digest})
            self.assertEqual(recovered["sqlite"]["status"], "failed")
            self.assertIn("missing", recovered["sqlite"]["error"])
            self.assertFalse((mountpoint / "profile.sqlite").exists())
