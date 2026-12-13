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

    def test_archive_rejects_a_changed_renderer_hash_and_keeps_old_archives_readable(self):
        from lurker_lab.suites.bundles import load_json
        from lurker_lab.suites.frozen import verify_tools
        from test_frozen import frozen_inputs

        _, inputs = frozen_inputs()
        identity = load_json(inputs["tools.json"])
        verify_tools(inputs["tools.zip"], identity)
        with TemporaryDirectory() as root:
            path = Path(root) / "tools.zip"
            path.write_bytes(inputs["tools.zip"])
            renderer = include_renderer(path)
            verify_tools(path.read_bytes(), identity, renderer)
            renderer["jinja2/__init__.py"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "renderer source mismatch"):
                verify_tools(path.read_bytes(), identity, renderer)
