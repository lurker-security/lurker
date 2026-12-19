from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.records import read_json
from lurker_lab.environment.packages import prepare_packages
from lurker_lab.environment.profiles import load_profile


class PackageTests(unittest.TestCase):
    def test_verify_uses_installed_version_and_native_minimum_without_consulting_the_catalog(self):
        from subprocess import CompletedProcess
        profile = dict(load_profile("debian"), packages=["bash"], package_minimums={"bash": "5"})
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.packages.apt_installed", return_value="5.3-1"), \
             patch("lurker_lab.environment.packages.apt_candidate") as candidate, \
             patch("lurker_lab.environment.packages.apt_repository_state", return_value={}), \
             patch("lurker_lab.environment.packages.command", return_value=CompletedProcess([], 0)) as run:
            lock, changes, missing = prepare_packages(profile, "sudo", directory, apply=False)
            self.assertEqual(lock["packages"], {"bash": "5.3-1"})
            self.assertEqual((changes, missing), ([], []))
            candidate.assert_not_called()
            run.assert_called_once_with(["/usr/bin/dpkg", "--compare-versions", "5.3-1", "ge", "5"], check=False)

    def test_install_by_name_records_the_actual_compatible_selection(self):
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
                    self.assertEqual(argv[-1], "two")
                    self.assertNotIn("one", argv)
                    installed["two"] = "2.1"
                return CompletedProcess(argv, 0, "", "")

            with patch("lurker_lab.environment.packages.apt_installed", side_effect=installed.get), \
                 patch("lurker_lab.environment.packages.apt_candidate", return_value="2.0"), \
                 patch("lurker_lab.environment.packages.apt_repository_state", return_value={"sources": {}}), \
                 patch("lurker_lab.environment.packages.command", side_effect=run):
                lock, changes, missing = prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(missing, ["two"])
                self.assertEqual(len(changes), 1)
                self.assertEqual(lock["packages"], {"one": "1.0", "two": "2.1"})
                _, changes, missing = prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(changes, [])
                self.assertEqual(missing, [])
        self.assertEqual(sum("install" in argv for argv in events), 1)

    def test_one_missing_package_does_not_target_existing_packages(self):
        from dataclasses import replace
        from subprocess import CompletedProcess
        from lurker_lab.environment.packages import package_adapter

        for name in ("debian", "ubuntu", "fedora", "opensuse"):
            profile = load_profile(name)
            original = package_adapter(profile["manager"], "/usr/bin/sudo")
            installed = {key: "1.0" for key in profile["packages"] if key != "age"}
            candidate_calls, transactions = [], []

            def command(argv, **kwargs):
                if argv[:len(original.install)] == original.install:
                    transactions.append(argv[len(original.install):])
                    installed["age"] = "2.0"
                return CompletedProcess(argv, 0, "", "")

            adapter = replace(original, installed=installed.get, repository_state=dict,
                              candidate=lambda key: candidate_calls.append(key) or "2.0")
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root, \
                 patch("lurker_lab.environment.packages.package_adapter", return_value=adapter), \
                 patch("lurker_lab.environment.packages.command", side_effect=command):
                prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                _, changes, missing = prepare_packages(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(candidate_calls, ["age"])
                self.assertEqual(transactions, [[original.argument("age", "2.0")]])
                self.assertEqual((changes, missing), ([], []))

    def test_verify_records_missing_packages_without_changes(self):
        profile = dict(load_profile("debian"), packages=["one"])
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.packages.apt_installed", return_value=None), \
             patch("lurker_lab.environment.packages.apt_candidate", return_value="1.0"), \
             patch("lurker_lab.environment.packages.apt_repository_state", return_value={}), \
             patch("lurker_lab.environment.packages.command") as run:
            lock, changes, missing = prepare_packages(profile, "/usr/bin/sudo", directory, apply=False)
            self.assertEqual(lock["optional_packages"], {"zfsutils-linux": None, "zfs-dkms": None})
            self.assertEqual(changes, [])
            self.assertEqual(missing, ["one"])
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
