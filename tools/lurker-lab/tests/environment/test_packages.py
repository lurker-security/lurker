from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.environment.packages import prepare_packages
from lurker_lab.environment.profiles import load_profile


class PackageTests(unittest.TestCase):
    def test_missing_packages_are_frozen_before_install(self):
        profile = dict(load_profile("debian"), packages=["one", "two"])
        installed = {"one": "1.0", "two": None}
        events = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(argv, **kwargs):
                from subprocess import CompletedProcess
                events.append(argv)
                if "install" in argv:
                    lock = read_json(root / "dependency-lock.json")
                    self.assertEqual(lock["packages"]["two"], "2.0")
                    self.assertEqual(argv[-1], "two=2.0")
                    installed["two"] = "2.0"
                return CompletedProcess(argv, 0, "", "")

            with patch("lurker_lab.environment.packages.apt_installed", side_effect=lambda name: installed[name]), \
                 patch("lurker_lab.environment.packages.apt_candidate", return_value="2.0"), \
                 patch("lurker_lab.environment.packages.apt_repository_state", return_value={"sources": {}}), \
                 patch("lurker_lab.environment.packages.command", side_effect=run):
                lock, changes, missing = prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(missing, ["two"])
                self.assertEqual(len(changes), 1)
                self.assertEqual(lock["packages"], {"one": "1.0", "two": "2.0"})
                _, changes, missing = prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(changes, [])
                self.assertEqual(missing, [])
        self.assertEqual(sum("install" in argv for argv in events), 1)

    def test_verify_records_missing_packages_without_changes(self):
        profile = dict(load_profile("debian"), packages=["one"])
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.packages.apt_installed", return_value=None), \
             patch("lurker_lab.environment.packages.apt_candidate", return_value="1.0"), \
             patch("lurker_lab.environment.packages.apt_repository_state", return_value={}), \
             patch("lurker_lab.environment.packages.command") as run:
            _, changes, missing = prepare_packages(profile, "/usr/bin/sudo", directory, apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(missing, ["one"])
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
