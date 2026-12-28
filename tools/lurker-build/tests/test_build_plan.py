from dataclasses import replace
from datetime import datetime, timedelta
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import lurker_build
from lurker_build.engine.deb_build import ASSETS
from lurker_build.engine.plan import DIRECTORY, prepare, read_plan, release_inputs
from lurker_build.engine.retire import RETIRE
from lurker_build.engine.workspace import checkout
from lurker_build.common.inventory import load_site
from lurker_build.common.layout import build_directory, prepare_layout
from lurker_build.common.recipes.macos_inputs import ASSETS as MAC_ASSETS
from lurker_build.common.source import local_files
from lurker_build.common.records import sha256_file


class BuildPlanTests(unittest.TestCase):
    def test_local_profiles_are_frozen_separately_from_git_dependencies(self):
        records = {f"{DIRECTORY}/folders.json": b'{"gocryptfs":{"go_minimum":"1.29"}}',
                   f"{DIRECTORY}/setup.json": b'{"jdk":{"minimum":28}}'}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile = root / "profiles/debian.json"
            profile.parent.mkdir()
            self.enterContext(patch("lurker_build.engine.plan.default_site_path", return_value=root / "site.toml"))
            self.enterContext(patch("lurker_build.engine.plan.coordinator_git", return_value="\n".join(records).encode()))
            with self.assertRaisesRegex(ValueError, "Missing Build profile"):
                release_inputs(root, "HEAD", records.__getitem__, ["debian"])
            profile.write_text('{"id":"debian","release_pattern":"stable"}')
            digests, targets, _ = release_inputs(root, "HEAD", records.__getitem__, ["debian"])
            self.assertEqual(set(digests), set(records))
            self.assertEqual(targets["debian"]["release_pattern"], "stable")
            profile.write_text('{"id":"fedora"}')
            with self.assertRaisesRegex(ValueError, "Expected Build profile for debian"):
                release_inputs(root, "HEAD", records.__getitem__, ["debian"])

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
            data = repo / "tools/lurker-build/src/lurker_build/common/dependencies"
            data.mkdir(parents=True)
            (data / "folders.json").write_text('{"gocryptfs":{"go_minimum":"1.29"}}')
            (data / "setup.json").write_text('{"jdk":{"minimum":28}}')
            (data / "netbsd-hammer2.json").write_text('{"version":"1.2.3"}')
            profiles = repo / "tools/lurker-build/conf/profiles"
            profiles.mkdir(parents=True)
            (profiles / "debian.json").write_text('{"id":"debian","release_pattern":"stable"}')
            (repo / "lurker/Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@invalid",
                            "commit", "-qm", "local only"], check=True)
            (repo / "lurker/Cargo.lock").write_text("dirty")
            (data / "folders.json").write_text("dirty")
            config = root / "site.toml"
            example = Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"
            worker_root = root / "native"
            config.write_text(example.read_text().replace("~/lurker-lab", str(worker_root)))
            site = replace(load_site(config), output_root=root / "results")
            files = {name: sha256_file(path) for name, path in local_files(Path(lurker_build.__file__).parent)
                     if name != "_build.json"}
            version = {"schema": 1, "commit": "a" * 40, "tree": "b" * 40, "files": files}
            source = read_plan(prepare(site, repo, "HEAD", None, version=version))
            self.assertIsNone(source["output"])
            self.assertEqual(source["assets"], {})
            self.assertEqual(source["controls"], ["B01", "B02", "B03", "R05"])
            with self.assertRaisesRegex(ValueError, "directly under"):
                prepare(site, repo, "HEAD", root / "escape", version=version)
            operation = prepare(site, repo, "HEAD", version=version)
            self.assertEqual(operation.parent, site.output_root / "build")
            self.assertEqual(set(site.output_root.iterdir()), {site.roots["build_root"], site.roots["package_root"]})
            output = site.output_root / "packages" / operation.name
            self.assertTrue((output / "manifest.json").is_file())
            plan = read_plan(operation)
            self.assertEqual(plan["output"], str(output.resolve()))
            for record, limit in ((plan, timedelta(minutes=45)), (source, timedelta(hours=4))):
                elapsed = datetime.fromisoformat(record["deadline"]) - datetime.fromisoformat(record["created"])
                self.assertEqual(elapsed, limit)
            self.assertEqual(plan["targets"]["debian"]["minimums"], {"go": "1.29", "java": 28})
            self.assertEqual(len(plan["dependencies"]), 4)
            self.assertEqual(plan["hammer2"], "netbsd/netbsd-hammer2-1.2.3.tgz")
            self.assertEqual(plan["lockfile_sha256"], hashlib.sha256(b"committed").hexdigest())
            self.assertEqual(set(plan["assets"]), (set(ASSETS) | set(MAC_ASSETS)) - {missing})
            self.assertEqual(plan["version"], "1.2.3")
            self.assertEqual(plan["controls"], [])
            self.assertEqual(len(plan["hosts"]), 11)
            partial = site.select(["fedora", "debian"])
            chosen = read_plan(prepare(partial, repo, "HEAD", version=version))
            self.assertEqual(set(chosen["hosts"]), {"debian", "fedora"})
            self.assertNotIn("hammer2", chosen)
            with self.assertRaisesRegex(ValueError, "original Build targets"):
                prepare(partial, repo, "HEAD", version=version, previous=operation)
            with zipfile.ZipFile(operation / "tools.zip") as tools:
                self.assertFalse(any(name.startswith(("lurker_build/environment/", "lurker_build/suites/"))
                                     for name in tools.namelist()))
            subprocess.run([sys.executable, "-IB", "-c",
                            "import sys;sys.path.insert(0,sys.argv[1]);import lurker_build.engine.worker",
                            str(operation / "tools.zip")], check=True, cwd=root)
            roots = plan["hosts"]["debian"]["roots"]
            prepare_layout(roots, "build_root")
            job = build_directory(roots, operation.name)
            job.mkdir(mode=0o700)
            request = plan | {"host": plan["hosts"]["debian"], "bundle": operation / "source.bundle",
                              "tools_path": operation / "tools.zip", "tools_sha256": plan["tools"]["sha256"]}
            # Direct checkout bypasses the private umask set by build.worker.main.
            previous = os.umask(0o077)
            try:
                inputs = checkout(job, request, roots, {"git": "git"}, {})
            finally:
                os.umask(previous)
            self.assertEqual(inputs.source, worker_root / "source" / operation.name)
            self.assertTrue(inputs.source.name.startswith("build-"))
            self.assertEqual((inputs.source / "lurker/Cargo.lock").read_text(), "committed")
            self.assertFalse((site.output_root / "source").exists())
            info = inputs.source.stat()
            self.assertEqual(info.st_mode & 0o077, 0)
            subprocess.run([sys.executable, "-IB", "-c", RETIRE, roots["source_root"], operation.name,
                            str(info.st_dev), str(info.st_ino), plan["product"]["commit"], "", ""], check=True)
            self.assertFalse(inputs.source.exists())
            self.assertTrue((job / "checkout.json").is_file())
            self.assertEqual((repo / "lurker/Cargo.lock").read_text(), "dirty")
            with self.assertRaisesRegex(ValueError, "fresh"):
                prepare(site, repo, "HEAD", output)
            (operation / "source.bundle").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "input changed"):
                read_plan(operation)
