from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.report_scope import report_labels
from lurker_lab.suites.report_supplements import read_supplements


class StandaloneResultsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.labels = report_labels()

    def test_native_script_results_preserve_retries_and_scoped_observations(self):
        path = self.root / "supplemental/firefox/debian"
        atomic_json(path / "second.json", {"status": "passed", "cases": [{"name": "profile", "status": "passed"}]})
        atomic_json(path / "first.json", {"status": "failed", "report_scope": "first attempt", "secret": "omit"})
        first, second = read_supplements([self.root, self.root], self.labels)["firefox"]
        self.assertEqual((first["status"], second["status"]), ("FAIL", "PASS"))
        self.assertEqual(second["details"], [{"name": "profile", "status": "PASS"}])
        self.assertNotIn("omit", str(first))

    def test_cannot_override_product_cases_or_guess_terminal_results(self):
        for check, status in (("V01", "PASS"), ("T11", "unknown")):
            path = self.root / "supplemental" / check / "coordinator/run.json"
            atomic_json(path, {"status": status})
            with self.assertRaises(ValueError):
                read_supplements([self.root], self.labels)
            path.unlink()

    def test_report_accepts_native_repeatability_as_a_saved_package_control(self):
        path = self.root / "supplemental/native-repeatability/macos/second.json"
        atomic_json(path, {"status": "passed", "report_scope": "Saved DMG comparison",
                           "cases": [{"name": "Matching recorded failures", "status": "passed"}]})
        result, = read_supplements([self.root], self.labels)["native-repeatability"]
        self.assertIn("native-repeatability", self.labels["Saved package controls"])
        self.assertEqual(result["host"], "macos")
        self.assertEqual(result["details"], [{"name": "Matching recorded failures", "status": "PASS"}])
