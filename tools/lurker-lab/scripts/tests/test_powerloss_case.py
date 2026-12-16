"""Exercise the two native phases without power or storage privileges."""

import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


exercise = runpy.run_path(str(Path(__file__).resolve().parents[3] / "qa" / "cases/powerloss_case.py"))["exercise"]


class PhaseTests(unittest.TestCase):
    def test_recovery_captures_before_sqlite_and_closes_on_data_failure(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "fixture"
        cli = root.parent / "cli"
        cli.write_bytes(b"test")
        args = ("campaign", str(cli), hashlib.sha256(b"test").hexdigest(), "geli")
        calls = []
        native = exercise.__globals__["sibling"]("test-backends.py")

        def terminal(argv, secret, timeout, log):
            calls.append(argv[2])
            native["private_text"](log, native["redact"](secret.encode(), [secret]))
            return {"exit_code": 0, "timed_out": False}

        def arm(folder, identifier):
            packet = {"sha256": "b" * 64}
            (folder / "ready.json").write_text(json.dumps(packet))
            return {"ready": packet, "pid": 321}

        io = {"fsync_path": lambda path: None, "preserve_database": lambda *paths: calls.append("capture"),
              "application_recovery": lambda *args: calls.append("readback") or {"file": {"status": "failed"}}}
        sources = {"test-backends.py": native | {"terminal": terminal}, "powerloss_workload.py": io}
        with patch.dict(exercise.__globals__, sibling=sources.__getitem__, arm=arm), patch("os.geteuid", return_value=0), \
                patch("os.path.ismount", side_effect=[False, True, False, True, False]):
            setup = exercise(root, "prepare", *args, "-")
            with self.assertRaisesRegex(ValueError, "acknowledgement"):
                exercise(root, "recover", *args, "c" * 64)
            result = exercise(root, "recover", *args, setup["ready"]["sha256"])
        self.assertEqual(calls, ["create", "mount", "mount", "capture", "readback", "unmount"])
        self.assertTrue(result["closed"])
        self.assertEqual(result["readback"]["file"]["status"], "failed")
        self.assertNotIn((root / "passphrase").read_text(), json.dumps([setup, result]))
