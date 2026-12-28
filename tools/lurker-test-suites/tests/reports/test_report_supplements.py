from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.reports.report_scope import report_labels
from lurker_lab.suites.reports.report_supplements import read_supplements


class StandaloneResultsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.labels = report_labels()

    def test_active_coordinator_controls_identify_current_checks(self):
        from lurker_lab.suites.control_evidence import CONTROLS, FORMAT, SELECTIONS
        self.assertIs(SELECTIONS[FORMAT], CONTROLS)
        for previous in ("coordinator-v2", "coordinator-v3"):
            self.assertNotEqual(SELECTIONS[previous]["T04-preflight"], CONTROLS["T04-preflight"])
        for name in sorted({name for checks in CONTROLS.values() for name in checks}):
            with self.subTest(name=name):
                suite = unittest.TestLoader().loadTestsFromName(name)
                self.assertEqual([case.id() for case in suite], [name])

    def test_native_script_results_preserve_retries_and_scoped_observations(self):
        path = self.root / "supplemental/scripts/debian"
        atomic_json(path / "second.json", {"status": "passed", "cases": [{"name": "profile", "status": "passed"}]})
        atomic_json(path / "first.json", {"status": "failed", "report_scope": "first attempt", "secret": "omit"})
        first, second = read_supplements([self.root, self.root], self.labels)["scripts"]
        self.assertEqual((first["status"], second["status"]), ("FAIL", "PASS"))
        self.assertEqual(second["details"], [{"name": "profile", "status": "PASS"}])
        self.assertNotIn("omit", str(first))
        self.assertEqual(first["scope"], "Historical observation · first attempt")
        self.assertEqual(second["scope"], "Historical observation · second")
        atomic_json(path / "third.json", {"format": "unknown", "status": "PASS"})
        with self.assertRaisesRegex(ValueError, "unsupported supplemental"):
            read_supplements([self.root], self.labels)

    def test_coordinator_observations_require_exact_tests_and_verified_traces(self):
        from lurker_lab.common.records import sha256_file
        from lurker_lab.suites.control_evidence import CONTROLS
        name, = CONTROLS["T01"]
        path = self.root / "supplemental/T01/coordinator/one.json"
        raw = self.root / "trace.json"
        trace = dict(name=name, executed=1, failures=1, errors=0, skipped=0,
                     source_sha256="a" * 64, output="private failure diagnosis")
        atomic_json(raw, trace)
        stamp = sha256_file(raw)
        saved = self.root / "control-evidence/one" / (stamp + ".json")
        atomic_json(saved, trace)
        packet = dict(format="coordinator-v1", check="T01", observations=[dict(name=name, sha256=stamp)])
        atomic_json(path, packet)
        row, = read_supplements([self.root], self.labels)["T01"]
        self.assertEqual(row["status"], "FAIL")
        self.assertNotIn("private failure", str(row))
        for invalid in (dict(packet, status="PASS"), dict(packet, observations=[])):
            atomic_json(path, invalid)
            with self.assertRaises(ValueError):
                read_supplements([self.root], self.labels)
        atomic_json(path, packet)
        atomic_json(saved, dict(trace, failures=0))
        with self.assertRaisesRegex(ValueError, "digest"):
            read_supplements([self.root], self.labels)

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
