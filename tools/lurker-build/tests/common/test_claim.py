from pathlib import Path
import tempfile
import unittest

from lurker_build.common.transport.jobs import observe_claim
from lurker_build.common.records import atomic_json


class ClaimTests(unittest.TestCase):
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

    def test_controls_require_original_claim_and_live_worker(self):
        from unittest.mock import patch
        from lurker_build.common import control
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            args = ("request", "tools", "module")
            atomic_json(root / "claim.json", dict(request_sha256="request", tools_sha256="tools", module="module"))
            atomic_json(root / "worker.json", {"pid": 42})
            pause = {"sequence": 1, "action": "pause"}
            with patch("lurker_build.common.transport.jobs.live_identity", return_value=True):
                with self.assertRaises(ValueError):
                    observe_claim(root, "wrong", "tools", "module", pause)
                self.assertIsNone(control.read(root))
                self.assertIsNone(observe_claim(root, *args, pause)["ack"])
                control.Control(root).update()
                self.assertEqual(observe_claim(root, *args, pause)["ack"], pause)
            atomic_json(root / "terminal.json", {"status": "PASS"})
            observe_claim(root, *args, {"sequence": 2, "action": "abort"})
            self.assertEqual(control.read(root), pause)
