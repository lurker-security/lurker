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

    def test_dnf_separates_native_architecture_rows_instead_of_joining_versions(self):
        with patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 0,
                   "gcc-c++\tx86_64\t16.2.1-3.fc45\n", "")) as query:
            self.assertEqual(dnf_candidate("gcc-c++", "/usr/bin/sudo"), "16.2.1-3.fc45")
        argv = query.call_args.args[0]
        self.assertIn("--arch=x86_64,noarch", argv)
        self.assertTrue(argv[argv.index("--queryformat") + 1].endswith("\n"))
        for rows in ("gcc-c++\ti686\t16.2.1-2.fc45\n", "foreign\tx86_64\t1\n",
                     "gcc-c++\tx86_64\t1\ngcc-c++\tx86_64\t2\n"):
            with self.subTest(rows=rows), patch("lurker_lab.environment.rpm_packages.query", return_value=CompletedProcess([], 0, rows, "")):
                with self.assertRaisesRegex(ValueError, "ambiguous"):
                    dnf_candidate("gcc-c++", "/usr/bin/sudo")


if __name__ == "__main__":
    unittest.main()
