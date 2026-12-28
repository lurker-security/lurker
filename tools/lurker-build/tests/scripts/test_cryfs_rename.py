"""Check the release boundary of the in-memory BSD CryFS comparison."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / "src/standalone/cryfs/qualify-rename.py"
SPEC = importlib.util.spec_from_file_location("qualify_rename", SCRIPT)
CONTROL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTROL)


class RenameQualificationTests(unittest.TestCase):
    def test_missing_or_skipped_removal_test_and_inconsistent_exit_are_rejected(self):
        cases = [{"name": name, "status": "RUN", "result": "COMPLETED"} for name in CONTROL.TESTS]
        report = {"testsuites": [{"name": CONTROL.SUITE, "testsuite": cases}], "failures": 0}
        self.assertEqual(CONTROL.failures(report, 0), [])
        with self.assertRaisesRegex(ValueError, "disagree"):
            CONTROL.failures(report, 1)
        removal = next(case for case in cases if case["name"] == "RenameToOtherDir_RemoveOldDir")
        removal["result"] = "SKIPPED"
        with self.assertRaisesRegex(ValueError, "incomplete"):
            CONTROL.failures(report, 0)
        cases.remove(removal)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            CONTROL.failures(report, 0)

    def test_existing_directory_removal_wait_still_blocks_candidate(self):
        wait = "RenameToOtherDir_RemoveOldDir"
        with (tempfile.TemporaryDirectory() as directory,
              patch.object(CONTROL.BUILD, "build", return_value={}) as build,
              patch.object(CONTROL, "run_tests", side_effect=[["RenameToOtherDir_Read", wait], [wait]]),
              patch("builtins.print")):
            output = Path(directory) / "comparison"
            with self.assertRaisesRegex(ValueError, "withhold"):
                CONTROL.compare(output, 2)
            self.assertEqual([call.kwargs["rename_variant"] for call in build.call_args_list],
                             ["baseline", "candidate"])
            with self.assertRaises(FileExistsError):
                CONTROL.compare(output, 2)

    def test_nonreturning_process_is_bounded_independently_of_the_removal_assertion(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch.object(CONTROL.subprocess, "run", side_effect=subprocess.TimeoutExpired("tests", 60)) as run):
            with self.assertRaises(subprocess.TimeoutExpired):
                CONTROL.run_tests(Path(directory))
            self.assertEqual(run.call_args.kwargs["timeout"], 60)
