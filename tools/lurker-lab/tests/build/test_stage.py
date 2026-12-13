from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import sha256_file
from lurker_lab.build.stage import BuildStopped, Stage


class StageControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        recipe = {"timeout_seconds": 60, "assertions": [{"id": "exit", "comparison": "exact", "expected": 0}]}
        self.stage = Stage(self.root, "B04", recipe, utc_text(utc_now() + timedelta(minutes=2)))

    def test_verified_exit_and_closed_input(self):
        def launch(stage):
            stage.command("exit", [sys.executable, "-c", "import sys;assert not sys.stdin.read();print('token=hidden')"],
                          self.root, {})
        self.stage.run(launch)
        self.assertEqual(self.stage.record["status"], "PASS")
        log, = self.stage.record["logs"]
        path = self.stage.result_root / log["path"]
        self.assertEqual(sha256_file(path), log["sha256"])
        self.assertEqual(path.read_text(), "token=[redacted]\n")

    def test_verified_failure_cannot_be_overwritten(self):
        with self.assertRaises(BuildStopped):
            self.stage.run(lambda stage: stage.check("exit", 17))
        with self.assertRaises(BuildStopped):
            self.stage.check("exit", 0)
        self.assertEqual(self.stage.record["status"], "FAIL")
        self.assertEqual(self.stage.record["checks"][0]["observed"], 17)

    def test_empty_stage_is_an_error(self):
        with self.assertRaises(BuildStopped):
            self.stage.run(lambda stage: None)
        self.assertEqual(self.stage.record["status"], "ERROR")
