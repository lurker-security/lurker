import csv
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
from lurker_lab.suites.planning.selection_csv import HEADER, read_selection
from lurker_lab.suites.qa_planner import prepare_qa
from test_planner import tool_identity


class PackagePlannerTests(unittest.TestCase):
    def test_csv_freezes_only_marked_hosts_and_variants_with_site_exclusions(self):
        from lurker_lab.suites.frozen import verify_archive
        from lurker_lab.suites.planning.qa_catalog import assigned_catalog

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example", package_qa=True)
            site = replace(site, output_root=root / "output")
            release(site.roots["package_root"], ["archlinux", "debian"])
            selection = root / "selection.csv"
            syntax = "none/none/none/none/login-user/cli/none/none/add-key"
            recipient = "gnupg/none/none/file/login-user/cli/none/none/gnupg-add"
            with selection.open("w", encoding="utf-8-sig", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=HEADER[::-1])
                writer.writeheader()
                writer.writerow(dict(case="A01", variant=syntax, debian="x", description="Help, syntax"))
                writer.writerow(dict(case="A02", variant=recipient, archlinux="X", ubuntu="excluded"))
            archive = prepare_qa(site, BUILD, version=tool_identity(), selection=selection)
            selection.unlink()
            frozen = verify_archive(archive)
            inventory = read_json(archive / "inventory.json")
            self.assertEqual(frozen["presentation"]["kind"], "pilot")
            self.assertEqual(frozen["plan"]["hosts"], ["archlinux", "debian"])
            self.assertEqual(inventory["selection"]["cases"], ["archlinux/A02/" + recipient, "debian/A01/" + syntax])
            catalog, rows = assigned_catalog(inventory["hosts"], inventory["selection"], inventory["exclusions"])
            self.assertEqual((catalog, rows), (frozen["catalog"], frozen["plan"]["plan"]))
            self.assertCountEqual([r["id"] for r in rows], ["B05", "B06", "B05", "B06", "A01", "A02"])
            excluded = [r["id"] for r in catalog["recipes"].values() if "not_applicable" in r["parameters"]]
            self.assertEqual(excluded, ["A02"])

    def test_csv_rejects_empty_ambiguous_or_invalid_selections(self):
        header = ",".join(HEADER)
        row = "A01,none/none/none/none/login-user/cli/none/none/add-key,X" + "," * len(HOST_IDS)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cases.csv"
            for content in ("", header, header + "\n" + row.replace("X", ""),
                            header.replace("macos", "debian") + "\n" + row,
                            header + "\n" + row + "\n" + row, header + "\n" + row[:-1],
                            header + "\n" + row.replace("X", "?"), header + "\n" + row.replace("A01", "B05")):
                with self.subTest(content=content), self.assertRaises(ValueError):
                    path.write_text(content)
                    read_selection(path)

    def test_full_cli_round_limits_selection_and_preserves_package_operations(self):
        from lurker_lab.suites.frozen import verify_archive
        from lurker_lab.suites.planning.execution_order import execution_order

        with tempfile.TemporaryDirectory() as directory:
            site = load_site(Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml")
            site = replace(site, output_root=Path(directory) / "output",
                           path=Path(__file__).resolve().parents[2] / "conf/site.toml.example")
            release(site.roots["package_root"], ["debian"])
            for kwargs in (dict(suites=("cli-file",)), dict(suites=("cli",), cases=("A02",))):
                with self.assertRaisesRegex(ValueError, "pilot"):
                    prepare_qa(site, BUILD, **kwargs)
            archive = prepare_qa(site, BUILD, version=tool_identity(), suites=("cli",))
            self.assertEqual(archive.parent, site.output_root / "test/rounds")
            self.assertEqual(read_json(archive / "inventory.json")["selection"], {"suites": ["cli"]})
            frozen = verify_archive(archive)
            self.assertEqual(frozen["presentation"]["kind"], "qualification")
            self.assertIn("only the CLI", frozen["presentation"]["limits"][-1])
            for host in HOST_IDS:
                rows = [row for row in frozen["plan"]["plan"] if row["host"] == host]
                rows = execution_order(rows, frozen["catalog"]["recipes"])
                self.assertEqual((rows[0]["id"], rows[-1]["id"]), ("B05", "B06"))
                self.assertGreater(len(rows), 2)
                for row in rows[1:-1]:
                    self.assertEqual(row["key"].split("/")[7], "cli")
                    self.assertNotIn("/device/", row["key"])
            recipes = frozen["catalog"]["recipes"].values()
            self.assertEqual(sum("not_applicable" in r["parameters"] for r in recipes), 26)

    def test_build_assignment_without_ssh_or_package_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = load_site(Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml")
            site = replace(site, output_root=root / "output", fixture_cache=root / "output/fixtures",
                           path=Path(__file__).resolve().parents[2] / "conf/site.toml.example")
            # Development tools may be configured. QA must not invoke them to rebuild a package.
            debian = site.hosts["debian"]
            self.assertIn("source_root", debian.roots)
            site.hosts["debian"] = replace(
                debian, tools={"git": "/usr/bin/git", "cargo": "/usr/bin/cargo"},
                devices=({"kind": "guest-disk"},), allow_reboot=True, allow_physical_device_tests=True,
                allow_hardware_stress_tests=True,
            )
            package = release(site.roots["package_root"], ["debian"]) / "debian/fixture.deb"
            version = tool_identity()
            with patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess")), \
                 patch("lurker_lab.common.transport.ssh.SSH.run", side_effect=AssertionError("unexpected SSH")):
                archive = prepare_qa(site, BUILD, version=version)
            self.assertEqual(archive.parent, site.output_root / "test/rounds")
            self.assertEqual(set(site.output_root.iterdir()), {site.roots["test_root"], site.roots["package_root"]})
            for entry in read_json(archive / "inventory.json")["hosts"].values():
                self.assertNotIn("source_root", entry["roots"])
                self.assertEqual(entry["devices"], [])
                self.assertFalse(entry["allow_reboot"])
                self.assertFalse(entry["allow_physical_device_tests"])
                self.assertFalse(entry["allow_hardware_stress_tests"])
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
                       "rows=qa_catalog()[1];assert rows and not any('/device/' in r['key'] for r in rows)")
            subprocess.run([sys.executable, "-ISB", "-c", command, str(archive / "tools.zip"), version["commit"]],
                           cwd=root, check=True)
            assignments = read_json(archive / "packages.json")
            self.assertEqual(set(assignments), set(HOST_IDS))
            self.assertIn("problem", assignments["ubuntu"])
            self.assertEqual(digest, assignments["debian"]["sha256"])
            transfer = pack_inputs(archive, root / "inputs.tar.gz")
            frozen = unpack_inputs(root / "inputs.tar.gz", transfer["sha256"], root / "worker")
            self.assertEqual(frozen["catalog"]["kind"], "qa")
            from lurker_lab.suites.planning.qa_catalog import assigned_catalog
            inventory = read_json(archive / "inventory.json")
            rules = inventory["exclusions"]
            self.assertEqual(len(rules), 4)
            rebuilt, rows = assigned_catalog(inventory["hosts"], {}, rules)
            self.assertEqual((rebuilt, rows), (frozen["catalog"], frozen["plan"]["plan"]))
            excluded = [r for r in rebuilt["recipes"].values() if "not_applicable" in r["parameters"]]
            self.assertEqual(len(excluded), 26)
            for rule, count in zip(rules, [4, 15, 5, 2]):
                matched = [r for r in excluded if r["parameters"]["not_applicable"] == rule["reason"]]
                self.assertEqual(len(matched), count)
                self.assertEqual({r["host"] for r in matched}, set(rule["hosts"]))
                self.assertEqual({r["id"] for r in matched}, set(rule["cases"]))
                for r in matched:
                    key = r["key"].split("/")
                    if "variant" in rule:
                        self.assertEqual(key[-1], rule["variant"])
                    else:
                        self.assertEqual(key[3], rule["filesystem"])
            self.assertNotIn("source.bundle", frozen["files"])
            self.assertFalse(any(r["phase"] in {"source", "build"} for r in frozen["catalog"]["recipes"].values()))
            self.assertTrue(read_json(archive / "fixtures.json")["reader_seeds"]["available"])
            self.assertEqual({row["host"] for row in frozen["plan"]["plan"]}, set(HOST_IDS))
            presentation = frozen["presentation"]
            self.assertEqual(presentation["schema"], 3)
            self.assertEqual(set(presentation["labels"]), {r["id"] for r in frozen["plan"]["plan"]})
            self.assertIn("fat32", presentation["matrix"]["debian"]["luks"])
            self.assertNotIn("ufs1", presentation["matrix"]["debian"]["luks"])
            self.assertIn("ext4 (read only)", presentation["matrix"]["openbsd"]["veracrypt"])
            self.assertEqual(presentation["limits"], [
                "Experimental filesystem tests are disabled.",
                "This round covers only the CLI on all eleven hosts.",
            ])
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
            package = release(site.roots["package_root"], ["debian"]) / "debian/fixture.deb"
            archive = prepare_qa(site, BUILD, version=tool_identity(), pilot="debian", campaign="full-storage")
            self.assertEqual(archive.parent, site.output_root / "test/campaigns")
            frozen = verify_archive(archive)
            self.assertEqual(frozen["presentation"]["kind"], "campaign")
            self.assertEqual(read_json(archive / "inventory.json")["selection"], {"campaign": "full-storage", "disposable": True})
            self.assertEqual(len(frozen["plan"]["plan"]), 8)
            self.assertEqual(read_json(archive / "packages.json")["debian"]["sha256"], sha256_file(package))
            from lurker_lab.suites.reports.publication import publish_snapshot, replay_snapshot
            missing = [{"host": "debian", "manifest_sha256": None, "transfer": "pending",
                        "reason": "AWAITING_RECEIPT"}]
            report = publish_snapshot(archive, missing, frozen["plan"]["created"])
            self.assertEqual(report, replay_snapshot(archive))
            self.assertEqual(report["counts"]["planned"], 6)
            self.assertEqual(report["verdict"], "INCOMPLETE")
            self.assertEqual(len(report["operations"]), 2)
            self.assertTrue((archive / "reports/1/report/hosts/debian/index.html").is_file())
