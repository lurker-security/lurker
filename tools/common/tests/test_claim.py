from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.transport.jobs import launch_job, observe_claim
from lurker_lab.common.records import atomic_json


class ClaimTests(unittest.TestCase):
    def test_setup_and_qa_cannot_claim_build_assignments(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for module in ("lurker_lab.build.worker", "lurker_build.engine.worker"):
                with self.subTest(module=module), self.assertRaisesRegex(ValueError, "unknown native worker"):
                    launch_job(root / "job", root / "request.json", "request", root / "tools.zip", "tools", module)
            self.assertFalse((root / "job").exists())

    def test_terminal_requires_same_worker_and_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            job = Path(folder) / "job"
            args = ("request", "tools", "module")
            self.assertEqual(observe_claim(job, *args)["status"], "absent")
            job.mkdir(mode=0o700)
            atomic_json(job / "claim.json", dict(request_sha256="request", tools_sha256="tools", module="module"))
            atomic_json(job / "terminal.json", {"status": "FAIL"})
            self.assertEqual(observe_claim(job, *args)["result"]["status"], "FAIL")
            for index in range(3):
                wrong = list(args)
                wrong[index] = "other"
                with self.assertRaises(ValueError):
                    observe_claim(job, *wrong)
