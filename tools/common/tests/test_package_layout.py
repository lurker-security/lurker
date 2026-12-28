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
            for project in ("lurker-build", "lurker-env", "lurker-test-suites"):
                (tools / project / "src").mkdir(parents=True)
            self.assertEqual(package_roots(package), {"": package})
            name = "common/source.py"
            path = package / name
            path.parent.mkdir(parents=True)
            path.write_text("common")
            self.assertEqual(source_path(package, name), path)
            identity = {"files": {name: sha256_file(path)}}
            archive = tools / "worker.zip"
            with patch("lurker_lab.common.source.__file__", str(package / "common/source.py")):
                package_tools(archive, identity)
            with ZipFile(archive) as worker:
                self.assertEqual(worker.read("lurker_lab/common/source.py"), b"common")
                self.assertEqual(set(worker.namelist()), {"lurker_lab/" + name for name in identity["files"]}
                                 | {"lurker_lab/_build.json"})
