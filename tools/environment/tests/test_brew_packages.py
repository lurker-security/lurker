from unittest.mock import patch
import unittest
import os
from subprocess import CompletedProcess
import tempfile

from lurker_lab.environment.brew_packages import candidate, installed
from lurker_lab.environment.packages import package_adapter, prepare_packages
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
        with patch("lurker_lab.environment.brew_packages.query", side_effect=["", "gnupg 2.5.24_1 2.4.0"]):
            self.assertIsNone(installed("gnupg"))
            with self.assertRaisesRegex(RuntimeError, "multiple Homebrew"):
                installed("gnupg")

    def test_doctor_and_apply_reuse_local_versions_and_request_only_missing_formulae(self):
        from lurker_lab.environment.inspection import inventory

        profile = load_profile("macos") | {"packages": ["gpatch", "libomp"]}
        kegs = {"gpatch": "2.7.6"}

        def query(argv):
            self.assertEqual(argv[1:], ["list", "--formula", "--versions"])
            return "\n".join(f"{name} {version}" for name, version in kegs.items())

        def install(argv, **options):
            self.assertEqual(argv, ["/opt/homebrew/bin/brew", "install", "--formula", "libomp"])
            kegs["libomp"] = "22.0"
            return CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as root, \
             patch("lurker_lab.environment.brew_packages.query", side_effect=query), \
             patch("lurker_lab.environment.brew_packages.repository_state", return_value={}), \
             patch("lurker_lab.environment.brew_packages.candidate", return_value="22.0") as candidate, \
             patch("lurker_lab.environment.packages.command", side_effect=install) as run:
            self.assertEqual(inventory(profile, "sudo")[0], {"gpatch": "2.7.6", "libomp": None})
            lock, changes, missing = prepare_packages(profile, "sudo", root, apply=True)
            self.assertEqual(missing, ["libomp"])
            self.assertEqual(changes[0]["owner"], os.getuid())
            self.assertEqual(lock["packages"], kegs)
            self.assertEqual(prepare_packages(profile, "sudo", root, apply=True)[1:], ([], []))
            candidate.assert_called_once_with("libomp")
            run.assert_called_once()

    def test_formula_installs_run_as_the_login_user(self):
        adapter = package_adapter("brew", "/usr/bin/sudo")
        self.assertNotIn("sudo", " ".join(adapter.install))
        self.assertEqual(adapter.install, ["/opt/homebrew/bin/brew", "install", "--formula"])


if __name__ == "__main__":
    unittest.main()
