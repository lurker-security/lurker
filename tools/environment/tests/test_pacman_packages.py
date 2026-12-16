from subprocess import CompletedProcess
from unittest.mock import patch
import unittest

from lurker_lab.environment.pacman_packages import candidate, installed
from lurker_lab.environment.packages import package_adapter


class PacmanTests(unittest.TestCase):
    def test_exact_version_argument_and_native_identity(self):
        adapter = package_adapter("pacman", "/usr/bin/sudo")
        self.assertEqual(adapter.argument("boost", "1.92.0-2"), "boost=1.92.0-2")
        with patch("lurker_lab.environment.pacman_packages.query", return_value=CompletedProcess([], 0, "boost 1.92.0-2\n", "")):
            self.assertEqual(installed("boost"), "1.92.0-2")
            with self.assertRaisesRegex(ValueError, "different package"):
                installed("other")

    def test_conflicting_sync_versions_are_rejected(self):
        with patch("lurker_lab.environment.pacman_packages.query", return_value=CompletedProcess([], 0, "Version : 1.0\nVersion : 2.0\n", "")):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                candidate("package")


if __name__ == "__main__":
    unittest.main()
