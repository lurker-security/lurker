from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from lurker_lab.suites.worker_dependencies import include_renderer


class WorkerDependenciesTests(unittest.TestCase):
    def test_portable_dependencies_load_without_any_host_site_packages(self):
        with TemporaryDirectory() as root:
            first = Path(root) / "first.zip"
            second = Path(root) / "second.zip"
            include_renderer(first)
            include_renderer(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with ZipFile(first) as archive:
                self.assertTrue(all(name.endswith((".py", "/LICENSE.txt")) for name in archive.namelist()))
            subprocess.run([sys.executable, "-I", "-S", "-B", "-c",
                            "import sys; sys.path.insert(0,sys.argv[1]); import jinja2,markupsafe",
                            str(first)], check=True, timeout=15)

    def test_wrong_coordinator_version_stops_before_dispatch(self):
        with TemporaryDirectory() as root, patch("lurker_lab.suites.worker_dependencies.distribution") as package:
            package.return_value.version = "unexpected"
            with self.assertRaisesRegex(ValueError, "version"):
                include_renderer(Path(root) / "tools.zip")
