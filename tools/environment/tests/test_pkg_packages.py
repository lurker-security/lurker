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

    def test_empty_pkg_error_still_identifies_the_missing_candidate(self):
        with patch("subprocess.run", return_value=CompletedProcess([], 1, "", "")):
            with self.assertRaisesRegex(RuntimeError, "rquery.*direnv"):
                candidate("direnv")

    @patch("sys.platform", "freebsd15")
    def test_module_candidates_must_match_the_running_kernel(self):
        for name, version in (("pefs-kmod", "g20260829.1502000,1"), ("hammer2", "1.2.13.1502000")):
            with self.subTest(name=name), patch("lurker_lab.environment.pkg_packages.query") as query:
                catalog = (f"{version}\tFreeBSD_version\t1502000\n"
                           "newer\tFreeBSD_version\t1501000\nnewer\tother\t1502000\n")
                query.side_effect = [CompletedProcess([], 0, catalog), CompletedProcess([], 0, "1502000\n")]
                self.assertEqual(candidate(name), version)
                self.assertEqual(query.call_args_list[0].args[0][1:], ["rquery", "-U", "%v\t%At\t%Av", name])
                query.assert_called_with(["/sbin/sysctl", "-n", "kern.osreldate"])

    @patch("sys.platform", "freebsd15")
    def test_stale_module_requires_replacement_and_other_ambiguity_is_rejected(self):
        stale = "old\tFreeBSD_version\t1501000\n"
        duplicates = "first\tFreeBSD_version\t1502000\nsecond\tFreeBSD_version\t1502000\n"
        with patch("lurker_lab.environment.pkg_packages.query") as query:
            query.side_effect = [CompletedProcess([], 0, result)
                                 for catalog in (stale, stale, duplicates) for result in (catalog, "1502000\n")]
            self.assertIsNone(installed("pefs-kmod"))
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                    candidate("pefs-kmod")


if __name__ == "__main__":
    unittest.main()
