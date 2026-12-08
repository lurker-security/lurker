from dataclasses import replace
import io
import subprocess
import sys
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.suites.release import build_unix
import test_workspace as fixtures
from test_unix_stage import MANIFEST, payload


class NativeReleaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source, self.git = self.fixture.root, self.fixture.source, self.fixture.git
        script = self.source / "scripts/build-unix.py"
        script.parent.mkdir()
        self.seed = self.root / "input-stage.tar.gz"
        script.write_text('''import argparse,hashlib,pathlib,shutil
p=argparse.ArgumentParser();p.add_argument("--output");a,_=p.parse_known_args()
output=pathlib.Path(a.output);output.mkdir()
shutil.copyfile(''' + repr(str(self.seed)) + ''',output/"package.tar.gz")
(output/"package.sha256").write_text(hashlib.sha256((output/"package.tar.gz").read_bytes()).hexdigest()+"  package.tar.gz\\n")
''')
        subprocess.run([self.git, "-C", str(self.source), "add", "."], check=True)
        subprocess.run([self.git, "-C", str(self.source), "-c", "user.name=Native fixture", "-c", "user.email=fixture@invalid",
                        "commit", "--quiet", "-m", "Native release fixture"], check=True)
        self.fixture.product = {"commit": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip(),
                                "tree": subprocess.check_output([self.git, "-C", str(self.source), "rev-parse", "HEAD^{tree}"], text=True).strip()}
        archive = self.root / "tools.zip"
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, product=self.fixture.product,
                              tools=self.fixture.inputs.tools | {"python": sys.executable}, tools_archive=archive,
                              tools_sha256=packaged["sha256"])
        self.identity = SimpleNamespace(system="Linux", arch="x86_64")

    def seed_archive(self, corrupted=False):
        files, manifest = payload(self.fixture.product["commit"], loader_relative=True)
        if corrupted:
            files["bin/lurker"] += b"changed"
        with tarfile.open(self.seed, "w:gz") as archive:
            for name, data in {**files, MANIFEST: json_bytes(manifest)}.items():
                entry = tarfile.TarInfo("lurker/" + name)
                entry.mode = 0o755 if name.startswith("bin/") else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

    def run_case(self):
        # This protocol fixture has no private engines; real pilots retain the full frozen set.
        def configure(recipe):
            recipe["parameters"]["backends"] = []
            recipe["assertions"][-1]["expected"] = []
        case = self.fixture.case("B04", configure=configure)
        self.case_work = case.work
        state = {}
        result = case.run(lambda item: build_unix(item, self.inputs, self.identity, self.root / "native-cache", state))
        return result, state

    def test_verified_native_staging_is_the_only_published_release_input(self):
        self.seed_archive()
        result, state = self.run_case()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(state["staged"]["sha256"], result["artifact_sha256"])
        self.assertTrue(state["staged"]["archive"].is_file())
        self.assertTrue(any(name.endswith("-staged.tar.gz") for name in result["evidence"]))
        self.assertEqual(state["artifacts"][0]["kind"], "staged")
        self.assertEqual(result["cleanup"], "clean")
        self.assertFalse((self.case_work / "staged").exists())
        self.assertTrue(any(name.endswith("-staging-retirement.json") for name in result["evidence"]))

    def test_unverified_retirement_fails_cleanup_and_preserves_the_published_archive(self):
        self.seed_archive()
        with patch("lurker_lab.suites.release.retire_unix_staging", return_value={"schema": 1, "clean": False, "status": "retained"}):
            result, state = self.run_case()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]), ("FAIL", "cleanup", "retained"))
        self.assertTrue(state["staged"]["archive"].is_file())
        self.assertTrue((self.case_work / "staged/package.tar.gz").is_file())

    def test_successful_builder_with_corrupted_payload_cannot_publish_a_release(self):
        self.seed_archive(corrupted=True)
        result, state = self.run_case()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["steps"][-1]["id"], "staged-manifest-valid")
        self.assertEqual(result["steps"][-1]["observed"], False)
        self.assertNotIn("staged", state)
        self.assertTrue((self.case_work / "staged/package.tar.gz").is_file())
        self.assertFalse(list((self.root / "results").rglob("*-staged.tar.gz")))


if __name__ == "__main__":
    unittest.main()
