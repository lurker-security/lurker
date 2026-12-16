import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).parents[1] / "scripts/build-linux-hammer2.py"
SPEC = importlib.util.spec_from_file_location("build_linux_hammer2", SCRIPT)
HAMMER2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HAMMER2)


class Hammer2BuildTests(unittest.TestCase):
    def test_upstream_minimum_is_not_bypassed(self):
        for release in ("6.18.67-gentoo", "7.2.11-300.fc45", "unknown"):
            with self.subTest(release=release), self.assertRaisesRegex(ValueError, "Linux 7.3"):
                HAMMER2.check_release(release)
        for release in ("7.3.0-15-generic", "7.3.4+deb13-amd64", "7.10.1-arch1-1"):
            HAMMER2.check_release(release)

    def test_no_output_left_for_corrupt_source(self):
        with TemporaryDirectory() as directory, patch.object(HAMMER2.os, "uname") as uname, \
             patch.object(HAMMER2.subprocess, "run") as run:
            uname.return_value.release = "7.3.9-300.fc45.x86_64"
            root = Path(directory)
            archive = root / HAMMER2.SOURCES["jdmanring/linux_hammer2"][2]
            archive.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                HAMMER2.build(root / "output", root, 2)
            run.assert_not_called()
            self.assertEqual(list(root.iterdir()), [archive])
