from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.arch_packages import prepare


class ArchPackageTests(unittest.TestCase):
    def test_only_missing_packages_and_their_new_dependencies_are_installed(self):
        from subprocess import CompletedProcess
        before = {"bash": "1", "python": "3.14"}
        planned = {"git": "2.56", "perl": "5.44"}
        profile = {"manager": "pacman", "packages": ["bash", "python", "git"], "sha256": "profile"}
        current = dict(before)
        events = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def step(name, argv, journal):
                events.append(argv)
                if name == "pacman-install":
                    lock = read_json(root / "dependency-lock.json")
                    self.assertEqual(lock["cohort"]["expected"], before | planned)
                    self.assertEqual(lock["packages"], {"bash": "1", "python": "3.14", "git": "2.56"})
                    self.assertEqual(argv[3:], ["-S", "--needed", "--noconfirm", "git"])
                    current.update(planned)
            with patch("lurker_lab.environment.arch_packages.inventory", side_effect=lambda: dict(current)), \
                 patch("lurker_lab.environment.arch_packages.native.query", return_value=CompletedProcess([], 0, "git 2.56\nperl 5.44\n", "")), \
                 patch("lurker_lab.environment.arch_packages.native.repository_state", return_value={"catalog": "fixed"}), \
                 patch("lurker_lab.environment.arch_packages.step", side_effect=step):
                lock, changes, missing = prepare(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(lock["cohort"]["accepted"], before | planned)
                self.assertEqual(missing, ["git"])
                self.assertEqual(len(changes), 1)
                _, repeat, missing = prepare(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(repeat, [])
                self.assertEqual(missing, [])
        self.assertEqual(len(events), 1)

    def test_plan_changing_existing_packages_stops_before_installation(self):
        with tempfile.TemporaryDirectory() as root, \
             patch("lurker_lab.environment.arch_packages.inventory", return_value={"bash": "1"}), \
             patch("lurker_lab.environment.arch_packages.native.query") as query, \
             patch("lurker_lab.environment.arch_packages.step") as step:
            query.return_value.stdout = "git 2\nbash 2\n"
            with self.assertRaisesRegex(ValueError, "Update the host separately"):
                prepare({"packages": ["git"]}, "/usr/bin/sudo", root, apply=True)
            step.assert_not_called()

    def test_verify_does_not_refresh_or_change_the_native_system(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch("lurker_lab.environment.arch_packages.inventory", return_value={"bash": "1"}), \
             patch("lurker_lab.environment.arch_packages.native.candidate", return_value="2"), \
             patch("lurker_lab.environment.arch_packages.native.repository_state", return_value={}), \
             patch("lurker_lab.environment.arch_packages.step") as step:
            lock, changes, missing = prepare({"packages": ["bash", "git"], "sha256": "profile"}, "/usr/bin/sudo", temporary, apply=False)
            self.assertEqual(lock["cohort"]["accepted"], {"bash": "1"})
            self.assertEqual(changes, [])
            self.assertEqual(missing, ["git"])
            step.assert_not_called()

    def test_external_package_or_catalog_change_blocks_installation(self):
        for changed in ("package", "catalog"):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temporary:
                inventories = [{"bash": "1"}, {"bash": "2" if changed == "package" else "1"}]
                catalogs = [{"catalog": "first"}, {"catalog": "changed" if changed == "catalog" else "first"}]
                with patch("lurker_lab.environment.arch_packages.inventory", side_effect=inventories), \
                     patch("lurker_lab.environment.arch_packages.native.query") as query, \
                     patch("lurker_lab.environment.arch_packages.native.repository_state", side_effect=catalogs), \
                     patch("lurker_lab.environment.arch_packages.step") as step:
                    query.return_value.stdout = "git 2\n"
                    with self.assertRaisesRegex(ValueError, "changed after"):
                        prepare({"packages": ["bash", "git"], "sha256": "profile"}, "/usr/bin/sudo", temporary, apply=True)
                    step.assert_not_called()


if __name__ == "__main__":
    unittest.main()
