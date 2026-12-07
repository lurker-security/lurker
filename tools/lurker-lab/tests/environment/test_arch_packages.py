from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.arch_packages import prepare


class ArchPackageTests(unittest.TestCase):
    def test_complete_cohort_and_changed_existing_prerequisites_are_frozen_before_upgrade(self):
        from subprocess import CompletedProcess
        before = {"bash": "1", "python": "3.14"}
        planned = {"python": "3.15", "git": "2.56", "perl": "5.44"}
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
                    self.assertEqual(lock["packages"], {"bash": "1", "python": "3.15", "git": "2.56"})
                    self.assertIn("-Su", argv)
                    current.update(planned)
            with patch("lurker_lab.environment.arch_packages.inventory", side_effect=lambda: dict(current)), \
                 patch("lurker_lab.environment.arch_packages.native.query", return_value=CompletedProcess([], 0, "python 3.15\ngit 2.56\nperl 5.44\n", "")), \
                 patch("lurker_lab.environment.arch_packages.native.repository_state", return_value={"catalog": "fixed"}), \
                 patch("lurker_lab.environment.arch_packages.step", side_effect=step):
                lock, changes, missing = prepare(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(lock["cohort"]["accepted"], before | planned)
                self.assertEqual(missing, ["git"])
                self.assertEqual(len(changes), 1)
                _, repeat, missing = prepare(profile, "/usr/bin/sudo", root, apply=True)
                self.assertEqual(repeat, [])
                self.assertEqual(missing, [])
        self.assertEqual(len(events), 2)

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
                    self.assertEqual(step.call_count, 1)


if __name__ == "__main__":
    unittest.main()
