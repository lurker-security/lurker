from unittest.mock import patch
import unittest

from lurker_lab.environment.brew_packages import candidate, installed
from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.profiles import load_profile


class BrewTests(unittest.TestCase):
    def test_macos_setup_includes_the_openmp_runtime_used_by_cryfs(self):
        profile = load_profile("macos")
        self.assertIn("libomp", profile["packages"])

    def test_formula_revision_and_conflicting_kegs(self):
        info = {"installed": [], "versions": {"stable": "2.5.24"}, "revision": 1}
        with patch("lurker_lab.environment.brew_packages.FORMULAE", {}), \
             patch("lurker_lab.environment.brew_packages.formula", return_value=info):
            self.assertEqual(candidate("gnupg"), "2.5.24_1")
            self.assertIsNone(installed("gnupg"))
            info["installed"] = [{"version": "2.5.24_1"}, {"version": "2.4.0"}]
            with self.assertRaisesRegex(RuntimeError, "multiple Homebrew"):
                installed("gnupg")

    def test_formula_installs_run_as_the_login_user(self):
        adapter = package_adapter("brew", "/usr/bin/sudo")
        self.assertNotIn("sudo", " ".join(adapter.install))
        self.assertEqual(adapter.install, ["/opt/homebrew/bin/brew", "install", "--formula"])


if __name__ == "__main__":
    unittest.main()
