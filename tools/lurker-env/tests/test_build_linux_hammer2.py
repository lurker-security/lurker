import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "src/builders/build-linux-hammer2.py"
SPEC = importlib.util.spec_from_file_location("build_linux_hammer2", SCRIPT)
HAMMER2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HAMMER2)


class Hammer2BuildTests(unittest.TestCase):
    def test_upstream_minimum_is_not_bypassed(self):
        with patch.dict(HAMMER2.RECIPE, minimum_linux="8.3"):
            for release in ("7.18.1-gentoo", "8.2.11-generic", "unknown"):
                with self.subTest(release=release), self.assertRaisesRegex(ValueError, "Linux 8.3"):
                    HAMMER2.check_release(release)
            for release in ("8.3.0-generic", "8.10.1-arch", "9.0.1+deb"):
                HAMMER2.check_release(release)

    def test_no_output_left_for_corrupt_source(self):
        with TemporaryDirectory() as directory, patch.object(HAMMER2.os, "uname") as uname, \
             patch.object(Path, "is_file", return_value=True), patch.object(HAMMER2.subprocess, "run") as run:
            uname.return_value.release = HAMMER2.RECIPE["minimum_linux"] + ".0-generic"
            root = Path(directory)
            archive = root / HAMMER2.SOURCES["linux_hammer2"]["sha256"]
            archive.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                HAMMER2.build(root / "output", root, 2)
            run.assert_not_called()
            self.assertEqual(list(root.iterdir()), [archive])
