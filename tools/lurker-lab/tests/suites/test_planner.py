from dataclasses import replace
import hashlib
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import lurker_lab
from lurker_lab.common.assets import ASSETS, source_path
from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.planner import prepare_pilot
from lurker_lab.suites.macos_inputs import ASSETS as MACOS_ASSETS
import test_workspace as fixtures


def tool_identity():
    package = Path(lurker_lab.__file__).parent
    inventory = {str(path.relative_to(package)): sha256_file(path) for path in package.rglob("*")
                 if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"} and path.name != "_build.json"}
    inventory.update({name: sha256_file(source_path(package, name)) for name in ASSETS})
    return {"schema": 1, "commit": "a" * 40, "tree": "b" * 40, "files": inventory}


class FrozenPilotPlannerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.source = self.fixture.source
        for name in ("extras/linux/io.lurker.desktop.desktop", "extras/assets/lurker.png", *MACOS_ASSETS):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixed native integration " + name).encode())
        subprocess.run([self.fixture.git, "-C", str(self.source), "add", "."], check=True)
        subprocess.run([self.fixture.git, "-C", str(self.source), "-c", "user.name=Native fixture", "-c", "user.email=fixture@invalid",
                        "commit", "--quiet", "-m", "Native source asset fixture"], check=True)
        site = load_site(Path(__file__).resolve().parents[2] / "examples/site.toml")
        self.site = replace(site, output_root=self.fixture.root / "coordinator", fixture_cache=self.fixture.root / "fixture-cache")

    def prepare(self, identifier="pilot-native-control", host="debian", suite="smoke"):
        with patch("lurker_lab.common.ssh.SSH.run", side_effect=AssertionError("planning must precede SSH")), \
             patch("lurker_lab.suites.fixtures.fetch_pinned", side_effect=OSError("offline control fixture")):
            return prepare_pilot(self.site, self.source, "HEAD", host, version=tool_identity(), identifier=identifier, suite=suite)

    def test_file_suite_freezes_all_file_variants_and_its_scope_before_ssh(self):
        root = self.prepare(suite="file")
        frozen = verify_archive(root)
        self.assertEqual(frozen["catalog"]["kind"], "file-pilot")
        self.assertEqual(len(frozen["plan"]["plan"]), 23)
        self.assertIn("E01 through E11", frozen["presentation"]["limits"][0])
        self.assertEqual(frozen["presentation"]["kind"], "pilot")
        self.assertFalse(read_json(root / "fixtures.json")["payloads"]["bitcoin.pdf"]["available"])

    def test_frontend_selection_freezes_only_the_implemented_frontend_cases(self):
        frozen = verify_archive(self.prepare(suite="frontend"))
        self.assertEqual(frozen["catalog"]["kind"], "frontend-pilot")
        self.assertEqual(len(frozen["plan"]["plan"]), 10)
        self.assertIn("S01, S02, S08", frozen["presentation"]["limits"][0])

    def test_unknown_suite_is_rejected_before_source_or_host_operations(self):
        with patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("invalid selection must not read source")):
            with self.assertRaisesRegex(ValueError, "unknown development suite"):
                self.prepare(suite="unknown")
        self.assertFalse(self.site.output_root.exists())

    def test_native_source_bundle_catalog_assets_and_missing_prerequisites_are_frozen_before_ssh(self):
        root = self.prepare()
        frozen = verify_archive(root)
        self.assertEqual([row["id"] for row in frozen["plan"]["plan"]], ["B01", "B02", "B03", "B04", "B05", "B06", "E01", "S01"])
        self.assertEqual(frozen["plan"]["suite_commit"], "a" * 40)
        self.assertNotEqual(frozen["plan"]["suite_commit"], frozen["plan"]["product_commit"])
        self.assertEqual(read_json(root / "setup/debian.json")["status"], "unavailable")
        self.assertFalse(read_json(root / "fixtures.json")["payloads"]["bitcoin.pdf"]["available"])
        assets = read_json(root / "source-assets.json")
        self.assertEqual(assets["commit"], frozen["plan"]["product_commit"])
        self.assertEqual(assets["files"]["extras/assets/lurker.png"], sha256_file(self.source / "extras/assets/lurker.png"))
        self.assertEqual(frozen["presentation"]["matrix"]["debian"], ["not selected"] * 10)

    def test_uncommitted_product_edits_are_preserved_and_cannot_become_expected_bytes(self):
        original = (self.source / "Cargo.lock").read_bytes()
        (self.source / "Cargo.lock").write_bytes(b"local developer edit\n")
        root = self.prepare()
        frozen = verify_archive(root)
        recipe = next(item for item in frozen["catalog"]["recipes"].values() if item["id"] == "B01")
        self.assertEqual(recipe["parameters"]["lockfile_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual((self.source / "Cargo.lock").read_bytes(), b"local developer edit\n")

    def test_mac_packaging_assets_are_frozen_from_the_product_commit_before_ssh(self):
        operations = {"workspace-check", "workspace-tests", "script-tests", "release-build", "package-install", "package-cycle", "cli-smoke", "age-passphrase"}
        original = sha256_file(self.source / "LICENSE")
        (self.source / "LICENSE").write_bytes(b"uncommitted license edit")
        with patch("lurker_lab.suites.planner.supported_operations", return_value=operations):
            root = self.prepare(host="macos")
        assets = read_json(root / "source-assets.json")
        self.assertEqual(set(assets["files"]), set(MACOS_ASSETS))
        self.assertEqual(assets["files"]["LICENSE"], original)
        self.assertEqual((self.source / "LICENSE").read_bytes(), b"uncommitted license edit")

    def test_unimplemented_native_packaging_is_rejected_before_source_or_host_operations(self):
        with patch("lurker_lab.suites.planner.bundle_source", side_effect=AssertionError("must reject before source transfer")), \
                patch("lurker_lab.suites.planner.supported_operations", return_value={"workspace-check"}):
            with self.assertRaisesRegex(ValueError, "not implemented"):
                prepare_pilot(self.site, self.source, "HEAD", "openbsd", version=tool_identity())
        self.assertFalse(self.site.output_root.exists())

    def test_netbsd_freezes_all_eight_native_operations_before_any_ssh_connection(self):
        root = self.prepare(host="netbsd")
        frozen = verify_archive(root)
        self.assertEqual(frozen["plan"]["hosts"], ["netbsd"])
        self.assertEqual(len(frozen["plan"]["plan"]), 8)
        smoke = next(recipe for recipe in frozen["catalog"]["recipes"].values() if recipe["id"] == "S01")
        self.assertIn("storage-inventory-readable", [item["id"] for item in smoke["assertions"]])

    def test_openbsd_freezes_all_eight_native_operations_before_any_ssh_connection(self):
        root = self.prepare(host="openbsd")
        frozen = verify_archive(root)
        self.assertEqual(frozen["plan"]["hosts"], ["openbsd"])
        self.assertEqual(len(frozen["plan"]["plan"]), 8)
        smoke = next(recipe for recipe in frozen["catalog"]["recipes"].values() if recipe["id"] == "S01")
        self.assertIn("storage-inventory-readable", [item["id"] for item in smoke["assertions"]])

    def test_a_prepared_round_cannot_be_replaced_by_a_second_plan(self):
        root = self.prepare()
        before = (root / "inputs.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.prepare()
        self.assertEqual((root / "inputs.json").read_bytes(), before)
