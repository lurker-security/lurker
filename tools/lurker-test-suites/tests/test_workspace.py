from datetime import timedelta
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.cargo_observations import MANIFESTS
from lurker_lab.suites.cases import Case
from lurker_lab.common.recipes.source_recipes import bounded_close_recipe
from lurker_lab.suites.planning.catalog import CLI_ACTIONS, pilot_recipes
from lurker_lab.common.commands import utc_now, utc_text
from lurker_build.engine.dragonfly_workspace import dragonfly_test_argv
from lurker_build.engine.source_controls import cargo_argv, script_tests, workspace_check, workspace_tests
from lurker_build.common.recipes.source_recipes import assertion
from archive_inputs import ArchiveInputs
from test_schema import plan

CLI_HELP = "\n".join(f"  {action:<21} Example" for action in CLI_ACTIONS)
CLI_STUB = f"""import sys
if sys.argv[1:] == ['--help']:
    print({CLI_HELP!r})
    raise SystemExit(0)
if sys.argv[1:] == ['lurker-lab-unrecognized-subcommand']:
    print('lurker: Unknown action "lurker-lab-unrecognized-subcommand". Run lurker help.', file=sys.stderr)
    raise SystemExit(1)
raise SystemExit(1)
"""



class WorkspaceAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        (self.source / "lurker").mkdir(parents=True)
        self.git = shutil.which("git")
        subprocess.run([self.git, "init", "--quiet", str(self.source)], check=True)
        (self.source / "lurker/Cargo.lock").write_text("fixed fixture lock\n")
        for manifest in MANIFESTS:
            path = self.source / manifest
            path.parent.mkdir(parents=True)
            path.write_text("fixed manifest\n")
        subprocess.run([self.git, "-C", str(self.source), "add", "."], check=True)
        subprocess.run([self.git, "-C", str(self.source), "-c", "user.name=Native fixture", "-c", "user.email=fixture@invalid",
                        "commit", "--quiet", "-m", "Native workspace fixture"], check=True)
        subprocess.run([self.git, "-C", str(self.source), "checkout", "--quiet", "--detach"], check=True)
        self.product = {"commit": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip(),
                        "tree": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD^{tree}"], text=True).strip()}
        self.rustc = self.executable("rustc-fixture", 'print("rustc fixture\\nhost: x86_64-unknown-linux-gnu")')
        self.cargo = self.executable("cargo-fixture", "")
        self.inputs = ArchiveInputs(self.source, self.product, {"git": self.git, "rustc": str(self.rustc), "cargo": str(self.cargo)},
                                  {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "CARGO_TARGET_DIR": str(self.root / "target")}, 1)

    def executable(self, name, body):
        path = self.root / name
        path.write_text("#!" + sys.executable + "\n" + body + "\n")
        path.chmod(0o755)
        return path

    def case(self, identifier, configure=None, host="debian"):
        recipe = next(item for item in pilot_recipes(host, sha256_file(self.source / "lurker/Cargo.lock")) if item["id"] == identifier)
        if configure is not None:
            configure(recipe)
        frozen = plan()
        frozen.update(created=utc_text(utc_now()), deadline=utc_text(utc_now() + timedelta(minutes=1)),
                      product_commit=self.product["commit"], product_tree=self.product["tree"])
        row = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(), assertions=[item["id"] for item in recipe["assertions"]])
        frozen["plan"], frozen["hosts"] = [row], [host]
        return Case(frozen, row, recipe, "1" * 64, self.root / "results", self.root / "work", "2" * 64)

    def cargo_artifacts(self):
        return [{"reason": "compiler-artifact", "manifest_path": str(self.source / manifest), "package_id": name,
                 "target": {"name": name, "kind": ["lib"]}, "profile": {"test": False}, "fresh": False,
                 "executable": None, "filenames": [str(self.root / "target" / name)]} for manifest, name in MANIFESTS.items()]

    def test_workspace_check_records_native_processes_and_all_four_members(self):
        values = self.cargo_artifacts() + [{"reason": "build-finished", "success": True}]
        self.executable("cargo-fixture", "import json\nfor value in " + repr(values) + ": print(json.dumps(value))")
        case = self.case("B01")
        result = case.run(lambda item: workspace_check(item, self.inputs))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["steps"][-2]["observed"], sorted(MANIFESTS.values()))
        self.assertTrue(any("compiler.json" in path for path in result["evidence"]))

    def test_exit_zero_with_no_workspace_artifacts_is_a_failed_assertion(self):
        self.executable("cargo-fixture", 'print(\'{"reason":"build-finished","success":true}\')')
        result = self.case("B01").run(lambda item: workspace_check(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"][-1]["id"], "workspace-members")

    def test_dirty_source_stops_before_the_compiler_or_cargo(self):
        (self.source / "untracked").write_text("foreign input")
        self.executable("rustc-fixture", 'raise RuntimeError("must not compile")')
        result = self.case("B01").run(lambda item: workspace_check(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual([step["id"] for step in result["steps"]], ["source-clean"])

    def test_unidentified_test_program_does_not_get_native_test_credit(self):
        self.executable("cargo-fixture", 'print(\'{"reason":"build-finished","success":true}\')\n'
                         'print("running 1 test\\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")')
        result = self.case("B02").run(lambda item: workspace_tests(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"][-1]["id"], "test-count")

    def test_bounded_close_runs_exactly_the_named_component_control(self):
        exact = 'session_close::tests::timeout_leaves_worker_alive_to_complete'
        artifact = next(value for value in self.cargo_artifacts() if value['package_id'] == 'lurker-cli')
        binary = str(self.root / 'target' / 'lurker-test')
        artifact.update(profile={'test': True}, executable=binary)
        output = [json.dumps(artifact), '{"reason":"build-finished","success":true}',
                  f'     Running unittests src/main.rs ({binary})', 'running 1 test', f'test {exact} ... ok',
                  'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s']
        log = '\n'.join(output)
        self.executable('cargo-fixture', 'import sys\n'
                        f'assert sys.argv[1:9] == ["test", "--manifest-path", "lurker/Cargo.toml", "--locked", "--package", "lurker-cli", "--bin", "lurker"]\n'
                        f'assert sys.argv[-3:] == {[exact, "--", "--exact"]!r}\n'
                        f'print({log!r})')
        case = self.case('B02', lambda recipe: recipe.update(bounded_close_recipe('openbsd')), host='openbsd')
        result = case.run(lambda item: workspace_tests(item, self.inputs))
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['steps'][-1]['id'], 'bounded-close-control-observed')

    def test_stable_dragonfly_workspace_runs_the_frozen_cargo_command(self):
        self.executable("cargo-fixture", "import os, sys\nassert sys.argv[1] == 'test'\nassert 'LURKER_BACKEND_DIR' not in os.environ\nraise SystemExit(41)")
        result = self.case("B02", host="dragonflybsd").run(lambda item: workspace_tests(item, self.inputs))
        self.assertEqual([(step["id"], step["status"]) for step in result["steps"]],
                         [("source-clean", "PASS"), ("cargo-test-exit", "FAIL")])
        self.assertEqual(result["steps"][-1]["exit"], 41)

    def test_archived_dragonfly_observer_builds_and_runs_from_the_frozen_source(self):
        source = self.source / "lurker/native/folder/gocryptfs/dragonfly/native.c"
        source.parent.mkdir(parents=True)
        source.write_text("/* native adapter source fixture */\n")
        self.script_fixture("import unittest\n")
        adapter_code = f"#!{sys.executable}\nprint('lurker DragonFly native folder adapter 4')\n"
        command = [
            "from pathlib import Path",
            "import sys",
            f"assert sys.argv[-3] == {str(source)!r}",
            "adapter = Path(sys.argv[-1])",
            f"adapter.write_text({adapter_code!r})",
            "adapter.chmod(0o700)",
        ]
        compiler = self.executable("cc-fixture", "\n".join(command))
        inputs = replace(self.inputs, tools=self.inputs.tools | {"cc": str(compiler)})
        self.executable("cargo-fixture", "import os\nfrom pathlib import Path\n"
                         "assert (Path(os.environ['LURKER_BACKEND_DIR']) / 'lurker-dragonfly-native').is_file()\n"
                         "raise SystemExit(41)")
        # The stable B02 recipe no longer requests an observer. Exercise the retained
        # observer adapter and its own explicit assertion separately.
        def with_observer(recipe):
            recipe["assertions"].insert(1, assertion("native-observer-ready"))

        def run_archive(item):
            inputs.source_clean(item)
            argv = dragonfly_test_argv(item, inputs, cargo_argv(inputs, "test"))
            item.command("cargo-test-exit", argv, inputs.source, inputs.environment)

        case = self.case("B02", configure=with_observer, host="dragonflybsd")
        with patch("lurker_build.engine.dragonfly_workspace.platform.system", return_value="DragonFly"):
            result = case.run(run_archive)
        self.assertEqual([(step["id"], step["status"]) for step in result["steps"]],
                         [("source-clean", "PASS"), ("native-observer-ready", "PASS"), ("cargo-test-exit", "FAIL")])
        self.assertEqual(result["steps"][-1]["exit"], 41)
        self.assertTrue(any("native-test-observer.json" in path for path in result["evidence"]))

    def test_an_attached_branch_cannot_replace_the_detached_qualification_checkout(self):
        subprocess.run([self.git, "-C", str(self.source), "switch", "--quiet", "-c", "foreign-branch"], check=True)
        result = self.case("B01").run(lambda item: workspace_check(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual([step["id"] for step in result["steps"]], ["source-clean"])

    def script_fixture(self, body):
        tests = self.source / "tools/lurker-build/tests/scripts"
        tests.mkdir(parents=True)
        for directory in ("lurker-env/tests/scripts", "lurker-test-suites/tests/scripts"):
            (self.source / "tools" / directory).mkdir(parents=True)
        (tests / "test_fixture.py").write_text(body)
        subprocess.run([self.git, "-C", str(self.source), "add", "."], check=True)
        subprocess.run([self.git, "-C", str(self.source), "-c", "user.name=Native fixture", "-c", "user.email=fixture@invalid",
                        "commit", "--quiet", "-m", "Native script fixture"], check=True)
        product = {"commit": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip(),
                   "tree": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD^{tree}"], text=True).strip()}
        self.product = product
        archive = self.root / "tools.zip"
        packaged = package_tools(archive)
        self.inputs = replace(self.inputs, product=product, tools=self.inputs.tools | {"python": sys.executable},
                              tools_archive=archive, tools_sha256=packaged["sha256"])

    def test_script_tests_record_each_result_with_the_frozen_helper_archive(self):
        self.script_fixture('import unittest\nclass Cases(unittest.TestCase):\n def test_pass(self): self.assertEqual(1,1)\n')
        result = self.case("B03").run(lambda item: script_tests(item, self.inputs))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["steps"][-3]["observed"], 1)
        self.assertTrue(any("python-tests.json" in name for name in result["evidence"]))
        self.assertFalse(list(self.source.rglob("*.pyc")))

    def test_script_skip_is_not_accepted_as_successful_native_execution(self):
        self.script_fixture('import unittest\nclass Cases(unittest.TestCase):\n @unittest.skip("unexpected")\n def test_skip(self): pass\n')
        result = self.case("B03").run(lambda item: script_tests(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"][-1]["id"], "unittest-exit")

    def test_script_class_setup_error_publishes_every_unstarted_case(self):
        self.script_fixture('''import unittest
class Broken(unittest.TestCase):
 @classmethod
 def setUpClass(cls): raise RuntimeError("native prerequisite unavailable")
 def test_first(self): raise AssertionError("must not run")
 def test_second(self): raise AssertionError("must not run")
''')
        result = self.case('B03').run(lambda item: script_tests(item, self.inputs))
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'unittest-exit'))
        path = next(name for name in result['evidence'] if name.endswith('-python-tests.json'))
        record = json.loads((self.root / 'results' / path).read_bytes())
        self.assertTrue(record['complete'])
        self.assertEqual((record['discovered'], record['executed'], record['failed']), (2, 0, 2))
        self.assertTrue(all(row['fixture'] == 'setUpClass (test_fixture.Broken)' for row in record['tests']))

    def test_script_process_exit_zero_cannot_hide_an_unfinished_test(self):
        self.script_fixture('import os,unittest\nclass Cases(unittest.TestCase):\n def test_exit(self): os._exit(0)\n')
        result = self.case("B03").run(lambda item: script_tests(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"][-2]["id"], "unittest-exit")
        self.assertEqual(result["steps"][-2]["status"], "PASS")
        self.assertEqual(result["steps"][-1]["id"], "test-count")


if __name__ == "__main__":
    unittest.main()
