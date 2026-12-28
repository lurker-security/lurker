from pathlib import Path
import hashlib
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from lurker_build.common import source, version
from lurker_build.common.records import atomic_json, read_json
from lurker_build.common.source import bundle_source, checkout_source, observe_checkout, package_tools, private_directory, worker_tools


class SourceTests(unittest.TestCase):
    def test_every_new_parent_is_private_under_a_permissive_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = os.umask(0o002)
            try:
                private_directory(root / "cache/sdks/uv")
            finally:
                os.umask(previous)
            for name in ("cache", "cache/sdks", "cache/sdks/uv"):
                self.assertEqual((root / name).stat().st_mode & 0o777, 0o700)

    def test_full_bundle_and_edit_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "product"
            subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
            (repo / "file").write_text("first revision\n")
            subprocess.run(["git", "-C", str(repo), "add", "file"], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                            "commit", "--quiet", "-m", "local-only input"], check=True)
            bundle = root / "source.bundle"
            expected = bundle_source(repo, "HEAD", bundle)
            development = root / "development"
            initial = checkout_source(bundle, development, expected, development=True)
            self.assertFalse(initial["dirty"])
            (development / "file").write_text("developer's edit\n")
            index = development / ".git/index"
            before = (index.read_bytes(), index.stat().st_mtime_ns)
            observed = observe_checkout(development, expected["commit"])
            self.assertTrue(observed["dirty"])
            self.assertEqual(observed["commit"], expected["commit"])
            self.assertEqual((index.read_bytes(), index.stat().st_mtime_ns), before)
            self.assertIsNone(observe_checkout(root / "absent"))
            repeated = checkout_source(bundle, development, expected, development=True)
            self.assertTrue(repeated["dirty"])
            self.assertEqual((development / "file").read_text(), "developer's edit\n")
            round_path = root / "round-1"
            with self.assertRaises(TimeoutError):
                checkout_source(bundle, round_path, expected, deadline="2000-01-01T00:00:00Z")
            self.assertFalse(round_path.exists())
            self.assertEqual(checkout_source(bundle, round_path, expected)["path"], str(round_path))
            self.assertEqual((round_path / "file").read_text(), "first revision\n")
            (round_path / "extra").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "differs"):
                checkout_source(bundle, round_path, expected)
            bundle.write_bytes(bundle.read_bytes() + b"corruption")
            with self.assertRaisesRegex(ValueError, "digest"):
                checkout_source(bundle, root / "round-2", expected)

    def test_tool_package_is_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(package_tools(root / "one.zip"), package_tools(root / "two.zip"))

    def test_dispatch_archive_uses_only_the_verified_source_inventory(self):
        import lurker_build
        package = Path(lurker_build.__file__).parent
        identity = {"schema": 1, "commit": "a" * 40,
                    "files": {"__init__.py": hashlib.sha256((package / "__init__.py").read_bytes()).hexdigest()}}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "tools.zip"
            package_tools(output, identity)
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.namelist(), ["lurker_build/__init__.py", "lurker_build/_build.json"])
            identity["files"]["__init__.py"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "source changed"):
                package_tools(output, identity)

    def test_checkout_worker_is_pinned_to_the_surrounding_commit_even_during_edits(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        repo = root / "product"
        package = repo / "tools/lurker-build/src/lurker_build"
        worker = package / "engine/worker.py"
        for name in ("__init__.py", "common/version.py", "engine/worker.py", "center/cli.py"):
            path = package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"committed")
        subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
        source.coordinator_git(repo, "add", ".")
        source.coordinator_git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                               "commit", "--quiet", "-m", "worker fixture")
        (package / "center/cli.py").write_bytes(b"client edit")
        self.enterContext(patch.object(version, "__file__", str(package / "common/version.py")))
        self.enterContext(patch.object(source, "__file__", str(package / "common/source.py")))

        def edit_after_check(directory, command, *args):
            result = source.coordinator_git(directory, command, *args)
            if command == "status":
                worker.write_bytes(b"late worker edit")
            return result

        with patch.object(version, "coordinator_git", side_effect=edit_after_check):
            identity = version.tools_identity()
        self.assertEqual(identity["commit"], source.coordinator_git(repo, "rev-parse", "HEAD").decode().strip())
        self.assertEqual(set(identity["files"]), {"__init__.py", "common/version.py", "engine/worker.py"})
        self.assertEqual(identity["files"]["engine/worker.py"], hashlib.sha256(b"committed").hexdigest())
        with self.assertRaisesRegex(ValueError, "source changed"):
            package_tools(root / "worker.zip", identity)
        with self.assertRaisesRegex(ValueError, "commit the Build worker sources"):
            version.tools_identity()

    def test_worker_excludes_operator_clients_and_settings(self):
        worker = {"__init__.py", "common/source.py", "engine/worker.py"}
        names = worker | {"web/server.py", "tui/app.py", "conf/site.toml", "center/store.py"}
        identity = {"files": {name: "hash" for name in names}}
        self.assertEqual(set(worker_tools(identity)["files"]), worker)

    def test_private_root_and_strict_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = private_directory(root / "private")
            atomic_json(private / "record.json", {"schema": 1})
            self.assertEqual(read_json(private / "record.json"), {"schema": 1})
            (private / "record.json").write_text('{"schema":1,"schema":2}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON"):
                read_json(private / "record.json")
            (root / "alias").symlink_to(private, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "private directory"):
                private_directory(root / "alias")


if __name__ == "__main__":
    unittest.main()
