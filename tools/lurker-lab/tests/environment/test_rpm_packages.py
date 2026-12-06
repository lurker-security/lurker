from subprocess import CompletedProcess
from unittest.mock import patch
import unittest

from lurker_lab.environment.packages import package_adapter
from lurker_lab.environment.rpm_packages import dnf_candidate, installed, zypper_candidate


class RPMTests(unittest.TestCase):
    def test_each_manager_receives_its_native_version_syntax(self):
        self.assertEqual(package_adapter("dnf", "/usr/bin/sudo").argument("cmake", "4.3.0-7.fc45"), "cmake-4.3.0-7.fc45")
        self.assertEqual(package_adapter("zypper", "/usr/bin/sudo").argument("cmake", "3.31.7-160100.2.1"), "cmake=3.31.7-160100.2.1")

    def test_install_can_download_frozen_packages_without_refreshing_metadata(self):
        install = package_adapter("dnf", "/usr/bin/sudo").install
        self.assertNotIn("--cacheonly", install)
        self.assertIn("--setopt=metadata_expire=never", install)

    def test_missing_and_ambiguous_native_versions(self):
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 1, "", "")):
            self.assertIsNone(installed("package"))
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 0, "1.0\n2.0\n", "")):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                dnf_candidate("package", "/usr/bin/sudo")

    def test_zypper_version_does_not_include_neighboring_fields(self):
        info = "Name : cmake\nVersion : 3.31.7-160100.2.1\nArch : x86_64\n"
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 0, info, "")):
            self.assertEqual(zypper_candidate("cmake"), "3.31.7-160100.2.1")


if __name__ == "__main__":
    unittest.main()
