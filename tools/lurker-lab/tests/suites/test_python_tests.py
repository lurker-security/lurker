import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.suites.python_tests import run


class NativePythonObservationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "product/scripts/tests").mkdir(parents=True)

    def run_fixture(self, body, allowed=()):
        if body:
            (self.root / "product/scripts/tests/test_fixture.py").write_text(body)
        atomic_json(self.root / "skips.json", list(allowed))
        source = Path(__file__).resolve().parents[2] / "src"
        code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.python_tests import main;raise SystemExit(main())"
        result = subprocess.run([sys.executable, "-c", code, str(source), "--source", str(self.root / "product"),
                                 "--output", str(self.root / "result.json"), "--skip-file", str(self.root / "skips.json")],
                                capture_output=True, timeout=30, env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"})
        return result, read_json(self.root / "result.json")

    def test_each_native_test_has_an_outcome_and_allowed_skips_are_explicit(self):
        body = '''import unittest
class Cases(unittest.TestCase):
    def test_pass(self): self.assertEqual(2+2,4)
    @unittest.skip("outside native profile")
    def test_skip(self): pass
'''
        process, result = self.run_fixture(body, ["test_fixture.Cases.test_skip"])
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        self.assertTrue(result["complete"])
        self.assertEqual((result["discovered"], result["executed"], result["passed"], result["skipped"]), (2, 1, 1, 1))
        self.assertEqual([row["outcome"] for row in result["tests"]], ["PASS", "SKIP"])
        self.assertEqual(result["unexpected_skips"], [])

    def test_an_unexpected_skip_fails_even_when_unittest_would_succeed(self):
        body = 'import unittest\nclass Cases(unittest.TestCase):\n @unittest.skip("not approved")\n def test_skip(self): pass\n'
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(result["unexpected_skips"], ["test_fixture.Cases.test_skip"])

    def test_empty_discovery_is_not_a_passing_selection(self):
        process, result = self.run_fixture("")
        self.assertEqual(process.returncode, 1)
        self.assertEqual(result["discovered"], 0)
        self.assertFalse(result["complete"])

    def test_subtest_failure_remains_an_individual_failure(self):
        body = '''import unittest
class Cases(unittest.TestCase):
    def test_subtests(self):
        for value in [1,2]:
            with self.subTest(value=value): self.assertEqual(value,1)
'''
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual([row["outcome"] for row in result["tests"][0]["subtests"]], ["PASS", "FAIL"])

    def test_subtest_skip_cannot_disappear_inside_a_successful_parent(self):
        body = '''import unittest
class Cases(unittest.TestCase):
    def test_subtests(self):
        for value in [1,2]:
            with self.subTest(value=value):
                if value==2: self.skipTest("not approved")
                self.assertEqual(value,1)
'''
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(result["unexpected_skips"])
        self.assertEqual(result["tests"][0]["subtests"][-1]["outcome"], "SKIP")

    def test_import_failure_is_recorded_without_a_false_successful_discovery(self):
        process, result = self.run_fixture('raise RuntimeError("fixture import failure")\n')
        self.assertEqual(process.returncode, 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["tests"][0]["outcome"], "ERROR")
        self.assertIn("fixture import failure", result["tests"][0]["reason"])

    def test_output_cannot_modify_the_source_or_follow_a_symbolic_link(self):
        source = self.root / "product"
        with self.assertRaisesRegex(ValueError, "outside the product"):
            run(source, source / "result.json", [])
        output = self.root / "linked.json"
        output.symlink_to(self.root / "unrelated.json")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            run(source, output, [])
        self.assertFalse((self.root / "unrelated.json").exists())


if __name__ == "__main__":
    unittest.main()
