from unittest.mock import patch
import unittest

from lurker_lab.environment.brew_packages import inventory
from lurker_lab.environment.profiles import load_profile


class BrewTests(unittest.TestCase):
    def test_macos_setup_includes_the_openmp_runtime_used_by_cryfs(self):
        profile = load_profile("macos")
        self.assertIn("libomp", profile["packages"])

    def test_upgrades_can_leave_previous_kegs_installed(self):
        with patch("lurker_lab.environment.brew_packages.query", return_value="uv 1.0 1.1\n"):
            self.assertEqual(inventory(["uv", "git"]), {"uv": "1.0 1.1", "git": None})
