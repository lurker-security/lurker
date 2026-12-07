from pathlib import Path
import os
from unittest.mock import patch
import tempfile
import unittest

from lurker_lab.common.jobs import launch_job, observe_job, process_identity
from lurker_lab.common.records import atomic_json, sha256_file


class JobTests(unittest.TestCase):
    def test_process_identity_is_stable_when_the_callers_locale_changes(self):
        expected = process_identity(os.getpid())
        self.assertTrue(expected)
        with patch.dict(os.environ, {"LC_ALL": "unavailable-fixture-locale"}):
            self.assertEqual(process_identity(os.getpid()), expected)
            self.assertEqual(os.environ["LC_ALL"], "unavailable-fixture-locale")

    def test_terminal_receipt_is_observed_without_relaunch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = root / "request.json"
            tools = root / "tools.zip"
            atomic_json(request, {"token": "a" * 32})
            tools.write_bytes(b"fixed tools")
            job = root / "job"
            job.mkdir(mode=0o700)
            claim = {"token": "a" * 32, "request_sha256": sha256_file(request),
                     "tools_sha256": sha256_file(tools), "module": "lurker_lab.environment.worker"}
            atomic_json(job / "claim.json", claim)
            atomic_json(job / "terminal.json", {"status": "PASS"})
            with patch("subprocess.Popen") as popen:
                for _ in range(2):
                    result = launch_job(job, request, sha256_file(request), tools, sha256_file(tools), claim["module"])
                    self.assertEqual(result["result"], {"status": "PASS"})
                popen.assert_not_called()
            atomic_json(request, {"token": "b" * 32})
            with self.assertRaisesRegex(ValueError, "claim differs"):
                launch_job(job, request, sha256_file(request), tools, sha256_file(tools), claim["module"])

    def test_live_worker_and_uncertain_claim(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(observe_job(root)["status"], "uncertain")
            atomic_json(root / "worker.json", {"pid": os.getpid(), "signature": process_identity(os.getpid())})
            self.assertEqual(observe_job(root)["status"], "running")
            atomic_json(root / "worker.json", {"pid": os.getpid(), "signature": "old process"})
            self.assertEqual(observe_job(root)["status"], "stopped")


if __name__ == "__main__":
    unittest.main()
