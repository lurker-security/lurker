import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.environment.packages import observe
from lurker_lab.environment.profiles import load_profile


class PackageTests(unittest.TestCase):
    def test_desktop_switch_only_adds_test_packages(self):
        for host in HOST_IDS:
            with self.subTest(host=host):
                with patch("lurker_lab.environment.profiles.read_test_modules", return_value={"desktop": False}):
                    cli = load_profile(host)
                with patch("lurker_lab.environment.profiles.read_test_modules", return_value={"desktop": True}):
                    desktop = load_profile(host)
                self.assertLessEqual(set(cli["packages"]), set(desktop["packages"]))
                self.assertNotEqual(cli["sha256"], desktop["sha256"])
                if host == "macos":
                    self.assertEqual(cli["packages"], desktop["packages"])
                    continue
                tool = "x11-misc/xdotool" if host == "gentoo" else "xdotool"
                self.assertIn(tool, set(desktop["packages"]) - set(cli["packages"]))
                self.assertFalse(any("xvfb" in name.lower() or "sway" in name for name in cli["packages"]))
                if host == "gentoo":
                    self.assertIn("x11-libs/libxkbcommon", cli["packages"])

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
