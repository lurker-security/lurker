"""Exercise the split source tree with no installed wheel or remote machines."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from lurker_lab import package_roots
from lurker_lab.common.assets import source_path
from lurker_lab.common.source import package_tools
from lurker_lab.common.records import sha256_file


class PackageLayoutTests(unittest.TestCase):
    def test_logical_paths_are_identical_in_the_checkout_and_worker(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory) / "tools"
            package = tools / "common/src/lurker_lab"
            build = tools / "lurker-build/src/lurker_build/engine/cli.py"
            build.parent.mkdir(parents=True)
            build.write_text("build")
            self.assertEqual(set(package_roots(package)), {"", "environment", "suites"})
            identity = {"files": {}}
            for owner, name in (("common", "common/source.py"), ("environment", "environment/cli.py"),
                                ("qa", "suites/cli.py")):
                path = package / name if owner == "common" else tools / owner / "src" / "cli.py"
                path.parent.mkdir(parents=True)
                path.write_text(owner)
                self.assertEqual(source_path(package, name), path)
                identity["files"][name] = sha256_file(path)
            archive = tools / "worker.zip"
            with patch("lurker_lab.common.source.__file__", str(package / "common/source.py")):
                package_tools(archive, identity)
            with ZipFile(archive) as worker:
                self.assertEqual(worker.read("lurker_lab/suites/cli.py"), b"qa")
                self.assertEqual(set(worker.namelist()), {"lurker_lab/" + name for name in identity["files"]}
                                 | {"lurker_lab/_build.json"})
