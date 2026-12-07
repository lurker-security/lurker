from datetime import timedelta
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.cargo_observations import MANIFESTS
from lurker_lab.suites.cases import Case
from lurker_lab.suites.catalog import pilot_recipes
from lurker_lab.suites.commands import utc_now, utc_text
from lurker_lab.suites.workspace import BuildInputs, workspace_check, workspace_tests
from test_schema import plan


class WorkspaceAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.git = shutil.which("git")
        subprocess.run([self.git, "init", "--quiet", str(self.source)], check=True)
        (self.source / "Cargo.lock").write_text("fixed fixture lock\n")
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
        self.inputs = BuildInputs(self.source, self.product, {"git": self.git, "rustc": str(self.rustc), "cargo": str(self.cargo)},
                                  {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "CARGO_TARGET_DIR": str(self.root / "target")}, 1)

    def executable(self, name, body):
        path = self.root / name
        path.write_text("#!" + sys.executable + "\n" + body + "\n")
        path.chmod(0o755)
        return path

    def case(self, identifier):
        recipe = next(item for item in pilot_recipes("debian", sha256_file(self.source / "Cargo.lock")) if item["id"] == identifier)
        frozen = plan()
        frozen.update(created=utc_text(utc_now()), deadline=utc_text(utc_now() + timedelta(minutes=1)),
                      product_commit=self.product["commit"], product_tree=self.product["tree"])
        row = {name: recipe[name] for name in ("key", "id", "host", "suite", "requires")}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(), assertions=[item["id"] for item in recipe["assertions"]])
        frozen["plan"] = [row]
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

    def test_an_attached_branch_cannot_replace_the_detached_qualification_checkout(self):
        subprocess.run([self.git, "-C", str(self.source), "switch", "--quiet", "-c", "foreign-branch"], check=True)
        result = self.case("B01").run(lambda item: workspace_check(item, self.inputs))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual([step["id"] for step in result["steps"]], ["source-clean"])


if __name__ == "__main__":
    unittest.main()
