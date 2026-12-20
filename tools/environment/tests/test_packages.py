import unittest
from unittest.mock import patch

from lurker_lab.environment.packages import observe
from lurker_lab.environment.profiles import load_profile


class PackageTests(unittest.TestCase):
    def test_missing_optional_packages_do_not_block(self):
        profile = load_profile("debian") | {"packages": ["git", "bash"]}
        with patch("lurker_lab.environment.packages.apt_installed", side_effect={"git": "2.5"}.get):
            record, missing = observe(profile)
        self.assertEqual(missing, ["bash"])
        self.assertEqual(record["packages"], {"git": "2.5", "bash": None})
        self.assertIn("zfsutils-linux", record["optional_packages"])

    def test_arch_records_only_listed_packages(self):
        profile = load_profile("archlinux") | {"packages": ["git"]}
        with patch("lurker_lab.environment.packages.command") as run:
            run.return_value.stdout = "git 2.5\nother 1.1\n"
            record, missing = observe(profile)
            run.assert_called_once_with(["/usr/bin/pacman", "-Q"])
        self.assertEqual(missing, [])
        self.assertEqual(record["packages"], {"git": "2.5"})
