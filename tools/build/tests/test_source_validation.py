from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.build import validation
from lurker_lab.build.stage import BuildStopped
from lurker_lab.common.inventory import HOST_IDS


class SourceValidationTests(unittest.TestCase):
    def test_targets(self):
        for host in HOST_IDS:
            names = list(validation.recipes(host, "a" * 64))
            self.assertEqual(names, ["B01", "B02", "B03"] + ([] if host == "macos" else ["R05"]))

    def test_only_dragonfly_workspace_tests_require_the_native_observer(self):
        for host in HOST_IDS:
            for name, recipe in validation.recipes(host, "a" * 64).items():
                checks = [item["id"] for item in recipe["assertions"]]
                if (host, name) == ("dragonflybsd", "B02"):
                    self.assertEqual(checks[:3], ["source-clean", "native-observer-ready", "cargo-test-exit"])
                else:
                    self.assertNotIn("native-observer-ready", checks)

    def test_independent_source_failure_and_block_are_retained(self):
        job = Path(self.enterContext(TemporaryDirectory()))
        report = {"stages": [], "retained": []}

        def action(stage, inputs):
            stage.add_evidence("source", {"token": "public"})
            if stage.prefix == "b01":
                stage.check("source-clean", False)
            for assertion in stage.recipe["assertions"]:
                stage.check(assertion["id"], 1 if assertion["id"] == "test-count" else assertion["expected"])

        def capacity(name):
            if name == "B03":
                raise BuildStopped("BLOCKED", "Insufficient storage")

        for name in ("workspace_check", "workspace_tests", "script_tests"):
            self.enterContext(patch.object(validation, name, action))
        inputs = SimpleNamespace(tools=dict.fromkeys(("cc", "rustc", "cargo", "make")))
        with self.assertRaisesRegex(BuildStopped, "B01 source-clean"):
            validation.validate_sources(job, inputs, SimpleNamespace(host_id="debian"), {},
                                        {"lockfile_sha256": "b" * 64, "deadline": "2099-01-01T00:00:00Z"},
                                        report, capacity)
        self.assertEqual([stage["status"] for stage in report["stages"]], ["FAIL", "PASS", "BLOCKED", "PASS"])
        self.assertTrue((job / "output/logs/b01-observation-source.txt").is_file())
