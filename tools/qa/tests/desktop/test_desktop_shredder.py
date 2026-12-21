"""Use a private sample and an inert form to check the Shredder driver."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.desktop import desktop_shredder as driver
from lurker_lab.suites.desktop.desktop_recipe import desktop_controls_recipe
from lurker_lab.suites.desktop.screenshots import image_names
from lurker_lab.suites.planning.groups import case_group


class ShredderTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory())).resolve() / "payload"
        self.sample = self.folder / "qa-sample"
        self.owner = Mock(features=[])
        self.form = self.enterContext(patch.object(driver, "_Controls")).return_value
        self.action = "scramble"
        self.fault = None
        self.form.click.side_effect = self.click

    def click(self, x, y):
        if (x, y) == (80, 171):
            self.action = "shred"
        if (x, y) == (647, 568) and self.fault == "cancel":
            self.sample.write_bytes(b"changed")
        if (x, y) != (795, 568):
            return
        if self.action != self.fault:
            if self.fault == "replace":
                self.sample.unlink()
            pattern = b"abc" if self.action == "scramble" else b"def"
            self.sample.write_bytes((pattern * len(driver.SAMPLE))[:len(driver.SAMPLE)])
        if self.action == "shred" and self.fault != "keep":
            self.sample.unlink()

    def test_only_the_x11_empty_form_can_be_saved(self):
        for name in HOST_IDS:
            if name == "macos":
                with self.assertRaises(ValueError):
                    desktop_controls_recipe(name, workflow=driver.WORKFLOW)
                continue
            recipe = desktop_controls_recipe(name, workflow=driver.WORKFLOW)
            self.assertEqual(case_group(recipe["key"]), "desktop-features")
            self.assertEqual(list(image_names(recipe)), ["shredder-form"])
            self.assertEqual(recipe["parameters"]["actions"], list(driver.STEPS))

    def test_cancel_overwrite_and_delete_the_same_open_file(self):
        self.assertTrue(driver.exercise_shredder(self.owner, self.folder, Mock()))
        self.assertEqual(self.owner.features, list(driver.STEPS))
        self.assertEqual(self.owner.drop_sample.call_count, 2)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_cancel_must_leave_the_file_unchanged(self):
        self.fault = "cancel"
        with self.assertRaises(ValueError):
            driver.exercise_shredder(self.owner, self.folder, Mock())
        self.assertEqual(self.owner.features[-1], "drop-accepted")

    def test_scramble_cannot_keep_the_old_bytes_or_replace_the_inode(self):
        for fault in ("scramble", "replace"):
            with self.subTest(fault=fault), TemporaryDirectory() as root:
                self.folder = Path(root).resolve() / "payload"
                self.sample = self.folder / "qa-sample"
                self.owner.features.clear()
                self.fault = fault
                with self.assertRaises(ValueError):
                    driver.exercise_shredder(self.owner, self.folder, Mock())
                self.assertEqual(self.owner.features[-1], "cancel-preserved")

    def test_delete_alone_cannot_pass(self):
        self.fault = "shred"
        with self.assertRaises(ValueError):
            driver.exercise_shredder(self.owner, self.folder, Mock())
        self.assertEqual(self.owner.features[-1], "scramble-kept")

    def test_overwrite_alone_cannot_pass(self):
        self.fault = "keep"
        with self.assertRaises(ValueError):
            driver.exercise_shredder(self.owner, self.folder, Mock())
        self.assertEqual(self.owner.features[-1], "shred-overwritten")

    def test_existing_folder_stops_before_drop(self):
        self.folder.mkdir()
        with self.assertRaises(FileExistsError):
            driver.exercise_shredder(self.owner, self.folder, Mock())
        self.owner.drop_sample.assert_not_called()
