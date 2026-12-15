from dataclasses import replace
from datetime import datetime, timedelta
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from lurker_lab.build.deb_build import ASSETS
from lurker_lab.build.plan import prepare, read_plan
from lurker_lab.common.inventory import load_site
from lurker_lab.common.recipes.macos_inputs import ASSETS as MAC_ASSETS
from lurker_lab.common.source import checkout_source
from test_planner import tool_identity


class BuildPlanTests(unittest.TestCase):
    def test_local_committed_bytes_and_build_only_worker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            missing = "assets/macos/dmg-background.tiff"
            for name in [*ASSETS, *MAC_ASSETS, "lurker/Cargo.lock"]:
                if name == missing:
                    continue
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"committed")
            (repo / "lurker/Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@invalid",
                            "commit", "-qm", "local only"], check=True)
            (repo / "lurker/Cargo.lock").write_text("dirty")
            site = replace(load_site(Path(__file__).resolve().parents[2] / "examples/site.toml"),
                           output_root=root / "results")
            source = read_plan(prepare(site, repo, "HEAD", None, version=tool_identity()))
            self.assertIsNone(source["output"])
            self.assertEqual(source["assets"], {})
            self.assertEqual(source["controls"], ["B01", "B02", "B03", "R05", "Y03"])
            with self.assertRaisesRegex(ValueError, "directly under"):
                prepare(site, repo, "HEAD", root / "escape", version=tool_identity())
            operation = prepare(site, repo, "HEAD", version=tool_identity())
            self.assertEqual(operation.parent, site.output_root / "build")
            self.assertEqual(set(site.output_root.iterdir()), set(site.roots.values()))
            output = site.output_root / "packages" / operation.name
            self.assertTrue((output / "manifest.json").is_file())
            plan = read_plan(operation)
            self.assertEqual(plan["output"], str(output.resolve()))
            for record, limit in ((plan, timedelta(minutes=45)), (source, timedelta(hours=4))):
                elapsed = datetime.fromisoformat(record["deadline"]) - datetime.fromisoformat(record["created"])
                self.assertEqual(elapsed, limit)
            self.assertEqual(plan["lockfile_sha256"], hashlib.sha256(b"committed").hexdigest())
            self.assertEqual(set(plan["assets"]), (set(ASSETS) | set(MAC_ASSETS)) - {missing})
            self.assertEqual(plan["version"], "1.2.3")
            self.assertEqual(plan["controls"], [])
            self.assertEqual(len(plan["hosts"]), 11)
            with zipfile.ZipFile(operation / "tools.zip") as tools:
                self.assertFalse(any(name.startswith(("lurker_lab/environment/", "lurker_lab/suites/"))
                                     for name in tools.namelist()))
            subprocess.run([sys.executable, "-IB", "-c",
                            "import sys;sys.path.insert(0,sys.argv[1]);import lurker_lab.build.worker",
                            str(operation / "tools.zip")], check=True, cwd=root)
            checkout_source(operation / "source.bundle", root / "private", plan["product"])
            self.assertEqual((root / "private/lurker/Cargo.lock").read_text(), "committed")
            self.assertEqual((repo / "lurker/Cargo.lock").read_text(), "dirty")
            with self.assertRaisesRegex(ValueError, "fresh"):
                prepare(site, repo, "HEAD", output)
            (operation / "source.bundle").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "input changed"):
                read_plan(operation)
