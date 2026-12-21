from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import unittest
from unittest.mock import patch

from release_fixture import BUILD, release
from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.suites.inputs_transfer import pack_inputs, unpack_inputs
from lurker_lab.suites.qa_planner import prepare_qa
from test_planner import tool_identity


class PackagePlannerTests(unittest.TestCase):
    def test_build_assignment_without_ssh_or_package_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = load_site(Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml")
            site = replace(site, output_root=root / "output", fixture_cache=root / "output/fixtures")
            # Development tools may be configured. QA must not invoke them to rebuild a package.
            debian = site.hosts["debian"]
            self.assertIn("source_root", debian.roots)
            site.hosts["debian"] = replace(debian, tools={"git": "/usr/bin/git", "cargo": "/usr/bin/cargo"})
            package = release(site.roots["package_root"], ["debian"]) / "debian/fixture.deb"
            version = tool_identity()
            with patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")), \
                 patch("lurker_lab.common.transport.ssh.SSH.run", side_effect=AssertionError("unexpected SSH")):
                archive = prepare_qa(site, BUILD, version=version)
            self.assertEqual(archive.parent, site.output_root / "test/rounds")
            self.assertEqual(set(site.output_root.iterdir()), {site.roots["test_root"], site.roots["package_root"]})
            for entry in read_json(archive / "inventory.json")["hosts"].values():
                self.assertNotIn("source_root", entry["roots"])
            self.assertFalse((archive / "packages").exists())
            self.assertEqual(read_json(archive / "inventory.json")["build"], BUILD)
            digest = sha256_file(package)
            package.unlink()
            with zipfile.ZipFile(archive / "tools.zip") as tools:
                self.assertFalse(any(name.endswith("/reader-seeds-v1.tar.gz") for name in tools.namelist()))
                self.assertFalse(any(name.startswith("lurker_lab/build/") for name in tools.namelist()))
                self.assertFalse(any(name.startswith("lurker_lab/environment/") for name in tools.namelist()))
            command = ("import sys;sys.path.insert(0,sys.argv[1]);"
                       "from lurker_lab.suites import worker;"
                       "from lurker_lab.common.version import tools_identity;"
                       "from lurker_lab.suites.planning.qa_catalog import qa_catalog;"
                       "import jinja2;assert tools_identity()['commit']==sys.argv[2];"
                       "rows=qa_catalog(reboot_hosts=set())[1];assert rows and not any('/device/' in r['key'] for r in rows)")
            subprocess.run([sys.executable, "-ISB", "-c", command, str(archive / "tools.zip"), version["commit"]],
                           cwd=root, check=True)
            assignments = read_json(archive / "packages.json")
            self.assertEqual(set(assignments), set(HOST_IDS))
            self.assertIn("problem", assignments["ubuntu"])
            self.assertEqual(digest, assignments["debian"]["sha256"])
            transfer = pack_inputs(archive, root / "inputs.tar.gz")
            frozen = unpack_inputs(root / "inputs.tar.gz", transfer["sha256"], root / "worker")
            self.assertEqual(frozen["catalog"]["kind"], "qa")
            self.assertNotIn("source.bundle", frozen["files"])
            self.assertFalse(any(r["phase"] in {"source", "build"} for r in frozen["catalog"]["recipes"].values()))
            self.assertTrue(read_json(archive / "fixtures.json")["reader_seeds"]["available"])
            self.assertEqual({row["host"] for row in frozen["plan"]["plan"]}, set(HOST_IDS))
            self.assertFalse(any(row["id"] in {"V10", "F06", "N06", "Y07"} for row in frozen["plan"]["plan"]))
            self.assertTrue(any(limit.startswith("No disposable disk assigned on ") and "freebsd" in limit
                                for limit in frozen["presentation"]["limits"]))
            for name in ("Normal reboots", "Hardware stress tests", "Physical device tests"):
                self.assertTrue(any(limit.startswith(name + " disabled on") for limit in frozen["presentation"]["limits"]))
            self.assertFalse(any(name.startswith(("packages/", "source", "profiles")) for name in frozen["files"]))

    def test_campaign_separate_archive_with_explicit_package_and_disposable_target(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from lurker_lab.suites.cli import main
        from lurker_lab.suites.frozen import verify_archive

        args = ["campaign", "--config", "site.toml", "--host", "debian", "--campaign", "full-storage"]
        for missing in (["--build", BUILD], ["--disposable"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as stop:
                main(args + missing)
            self.assertEqual(stop.exception.code, 64)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = load_site(Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml")
            site = replace(site, output_root=root / "output")
            with self.assertRaisesRegex(ValueError, "allow_hardware_stress_tests"):
                prepare_qa(site, BUILD, pilot="debian", campaign="power-loss")
            self.assertFalse(site.output_root.exists())
            package = release(site.roots["package_root"], ["debian"]) / "debian/fixture.deb"
            archive = prepare_qa(site, BUILD, version=tool_identity(), pilot="debian", campaign="full-storage")
            self.assertEqual(archive.parent, site.output_root / "test/campaigns")
            frozen = verify_archive(archive)
            self.assertEqual(frozen["presentation"]["kind"], "campaign")
            self.assertEqual(read_json(archive / "inventory.json")["selection"], {"campaign": "full-storage", "disposable": True})
            self.assertEqual(len(frozen["plan"]["plan"]), 8)
            self.assertEqual(read_json(archive / "packages.json")["debian"]["sha256"], sha256_file(package))
