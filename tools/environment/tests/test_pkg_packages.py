from subprocess import CompletedProcess
from unittest.mock import patch
import unittest

from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.pkg_packages import candidate, installed


class PkgTests(unittest.TestCase):
    def test_pin_and_missing_package(self):
        adapter = package_adapter("pkg", "/usr/local/bin/sudo")
        self.assertEqual(adapter.argument("go", "1.26_21,2"), "go-1.26_21,2")
        self.assertEqual(adapter.install, ["/usr/local/bin/sudo", "-n", "/usr/local/sbin/pkg", "install", "-y", "-U"])
        with patch("lurker_lab.environment.pkg_packages.query", return_value=CompletedProcess([], 1, "", "")):
            self.assertIsNone(installed("missing"))

    def test_ambiguous_candidates_require_a_repository_choice(self):
        with patch("lurker_lab.environment.pkg_packages.query", return_value=CompletedProcess([], 0, "1.0\n2.0\n", "")):
            with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                candidate("tool")


if __name__ == "__main__":
    unittest.main()
