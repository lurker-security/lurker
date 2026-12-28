import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lurker_build.common.records import atomic_json, read_json
from lurker_build.engine.python_tests import run


class NativePythonObservationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for directory in ("lurker-build/tests/scripts", "lurker-env/tests/scripts", "lurker-test-suites/tests/scripts"):
            (self.root / "product/tools" / directory).mkdir(parents=True)

    def run_fixture(self, body, allowed=()):
        if body:
            (self.root / "product/tools/lurker-build/tests/scripts/test_fixture.py").write_text(body)
        atomic_json(self.root / "skips.json", list(allowed))
        source = Path(__file__).resolve().parents[1] / "src"
        code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_build.engine.python_tests import main;raise SystemExit(main())"
        result = subprocess.run([sys.executable, "-c", code, str(source), "--source", str(self.root / "product"),
                                 "--output", str(self.root / "result.json"), "--skip-file", str(self.root / "skips.json")],
                                capture_output=True, timeout=30, env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"})
        return result, read_json(self.root / "result.json")

    def test_all_script_owners_keep_their_original_test_ids(self):
        for index, directory in enumerate(("lurker-build/tests/scripts", "lurker-env/tests/scripts", "lurker-test-suites/tests/scripts")):
            test = self.root / "product/tools" / directory / f"test_part{index}.py"
            test.write_text("import unittest\nclass Case(unittest.TestCase):\n    def test_part(self): pass\n")
        process, result = self.run_fixture("")
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        self.assertEqual([row["id"] for row in result["tests"]], [f"test_part{i}.Case.test_part" for i in range(3)])

    def test_earlier_split_revision_keeps_qa_scripts(self):
        tools = self.root / "product/tools"
        (tools / "lurker-test-suites").rename(tools / "qa")
        (tools / "qa/tests/scripts/test_old.py").write_text(
            "import unittest\nclass Older(unittest.TestCase):\n    def test_old(self): pass\n")
        process, result = self.run_fixture("")
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        self.assertEqual([row["id"] for row in result["tests"]], ["test_old.Older.test_old"])

    def test_pre_move_revision_uses_its_own_scripts(self):
        checkout = self.root / "product"
        (checkout / "scripts").mkdir()
        (checkout / "tools/lurker-build/tests/scripts").rename(checkout / "scripts/tests")
        (checkout / "scripts/tests/test_previous.py").write_text(
            "import unittest\nclass Earlier(unittest.TestCase):\n    def test_old_recipe(self): pass\n")
        process, result = self.run_fixture("")
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        self.assertEqual([row["id"] for row in result["tests"]], ["test_previous.Earlier.test_old_recipe"])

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

    def test_class_setup_failure_keeps_each_unstarted_test_and_an_independent_class(self):
        body = '''import unittest
class Broken(unittest.TestCase):
    @classmethod
    def setUpClass(cls): raise RuntimeError("missing native input")
    def test_first(self): raise AssertionError("must not run")
    def test_second(self): raise AssertionError("must not run")
class Independent(unittest.TestCase):
    def test_pass(self): pass
'''
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(result['complete'])
        self.assertEqual((result['discovered'], result['executed'], result['failed'], result['passed']), (3, 1, 2, 1))
        affected = [row for row in result['tests'] if 'fixture' in row]
        self.assertEqual([row['id'] for row in affected], ['test_fixture.Broken.test_first', 'test_fixture.Broken.test_second'])
        self.assertTrue(all(row['outcome'] == 'ERROR' and row['fixture'] == 'setUpClass (test_fixture.Broken)'
                            and 'missing native input' in row['reason'] for row in affected))

    def test_module_setup_failure_accounts_for_all_discovered_classes_without_execution_credit(self):
        body = '''import unittest
def setUpModule(): raise RuntimeError("module prerequisite missing")
class First(unittest.TestCase):
    def test_first(self): raise AssertionError("must not run")
class Second(unittest.TestCase):
    def test_second(self): raise AssertionError("must not run")
'''
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(result['complete'])
        self.assertEqual((result['discovered'], result['executed'], result['failed']), (2, 0, 2))
        self.assertTrue(all(row['fixture'] == 'setUpModule (test_fixture)' and row['outcome'] == 'ERROR'
                            for row in result['tests']))

    def test_class_setup_skip_is_checked_against_each_frozen_test_id(self):
        body = '''import unittest
class OutsideProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls): raise unittest.SkipTest("another native platform")
    def test_first(self): raise AssertionError("must not run")
    def test_second(self): raise AssertionError("must not run")
class Independent(unittest.TestCase):
    def test_pass(self): pass
'''
        allowed = ['test_fixture.OutsideProfile.test_first']
        process, result = self.run_fixture(body, allowed)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(result['complete'])
        self.assertEqual((result['executed'], result['passed'], result['skipped']), (1, 1, 2))
        self.assertEqual(result['unexpected_skips'], ['test_fixture.OutsideProfile.test_second'])

    def test_teardown_error_remains_visible_and_cannot_rewrite_successful_test_bodies(self):
        body = '''import unittest
class Cases(unittest.TestCase):
    def test_pass(self): pass
    @classmethod
    def tearDownClass(cls): raise RuntimeError("cleanup failed")
'''
        process, result = self.run_fixture(body)
        self.assertEqual(process.returncode, 1)
        self.assertFalse(result['complete'])
        self.assertEqual(result['failed'], 1)
        self.assertEqual(result['tests'][0]['outcome'], 'PASS')
        self.assertEqual(result['tests'][1]['id'], 'tearDownClass (test_fixture.Cases)')
        self.assertNotIn('fixture', result['tests'][0])

    def test_allowed_module_skip_cannot_pass_without_an_executed_test(self):
        body = '''import unittest
def setUpModule(): raise unittest.SkipTest("another platform")
class First(unittest.TestCase):
    def test_first(self): raise AssertionError("must not run")
class Second(unittest.TestCase):
    def test_second(self): raise AssertionError("must not run")
'''
        allowed = ['test_fixture.First.test_first', 'test_fixture.Second.test_second']
        process, result = self.run_fixture(body, allowed)
        self.assertEqual(process.returncode, 1)
        self.assertTrue(result['complete'])
        self.assertEqual((result['discovered'], result['executed'], result['failed'], result['skipped']), (2, 0, 0, 2))
        self.assertEqual(result['unexpected_skips'], [])
        self.assertTrue(all(row['fixture'] == 'setUpModule (test_fixture)' for row in result['tests']))


if __name__ == "__main__":
    unittest.main()
