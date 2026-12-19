from subprocess import CompletedProcess
from unittest.mock import patch
import unittest

from lurker_lab.environment.packages import package_adapter, satisfies
from lurker_lab.environment.profiles import load_profile
from lurker_lab.environment.pkg_packages import PKG, installed


class PkgTests(unittest.TestCase):
    def test_pkg_selects_the_package_version(self):
        adapter = package_adapter("pkg", "/usr/local/bin/sudo")
        self.assertIsNone(adapter.candidate)
        self.assertEqual(adapter.argument("go", "1.26_21,2"), "go")
        self.assertEqual(adapter.install, ["/usr/local/bin/sudo", "-n", PKG, "install", "-y", "-U"])

    def test_dragonfly_python_xml_binding_accepts_a_newer_expat(self):
        profile = load_profile("dragonflybsd")
        minimum = profile["package_minimums"]["expat"]
        with patch("lurker_lab.environment.packages.command") as compare:
            for order, accepted in (("<", False), ("=", True), (">", True)):
                compare.return_value = CompletedProcess([], 0, order + "\n")
                self.assertEqual(satisfies(profile, "expat", "installed"), accepted)
                compare.assert_called_with([PKG, "version", "-t", "installed", minimum])

    def test_installed_version_comes_from_pkg_for_all_packages(self):
        for name in ("pefs-kmod", "hammer2", "go"):
            with self.subTest(name=name), patch("lurker_lab.environment.pkg_packages.query") as query:
                query.return_value = CompletedProcess([], 0, "1.0_1,2\n")
                self.assertEqual(installed(name), "1.0_1,2")
                query.assert_called_once_with([PKG, "query", "%v", name], check=False)

    def test_missing_or_ambiguous_installation(self):
        with patch("lurker_lab.environment.pkg_packages.query") as query:
            query.return_value = CompletedProcess([], 1, "")
            self.assertIsNone(installed("missing"))
            query.return_value = CompletedProcess([], 0, "1.0\n2.0\n")
            with self.assertRaisesRegex(RuntimeError, "multiple installed"):
                installed("tool")


if __name__ == "__main__":
    unittest.main()
