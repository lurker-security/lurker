from pathlib import Path
import hashlib
import os
import subprocess
import tempfile
import unittest
import zipfile

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.source import bundle_source, checkout_source, observe_checkout, package_tools, private_directory, worker_tools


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
        import lurker_lab
        package = Path(lurker_lab.__file__).parent
        identity = {"schema": 1, "commit": "a" * 40,
                    "files": {"__init__.py": hashlib.sha256((package / "__init__.py").read_bytes()).hexdigest()}}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "tools.zip"
            package_tools(output, identity)
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.namelist(), ["lurker_lab/__init__.py", "lurker_lab/_build.json"])
            identity["files"]["__init__.py"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "source changed"):
                package_tools(output, identity)

    def test_setup_and_build_exclude_each_other_and_qa_payloads(self):
        common = {"__init__.py", "common/source.py"}
        names = common | {"environment/worker.py", "build/worker.py", "suites/worker.py",
                          "_assets/reader-seeds.json", "suites/payloads/example.pdf"}
        identity = {"files": {name: "hash" for name in names}}
        for component in ("environment", "build"):
            selected = worker_tools(identity, component)
            self.assertEqual(set(selected["files"]), common | {component + "/worker.py"})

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
