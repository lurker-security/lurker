"""Only owned operation trees may be retired."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_build.common.retention import archives, remove_tree


class RemovalTests(unittest.TestCase):
    def test_link_above_site_is_allowed_but_managed_links_are_not(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (root / "srv").symlink_to(root / "physical")
        site = root / "physical/build/lurker"
        job = site / "work/job"
        job.mkdir(parents=True, mode=0o700)
        (site / "alias").symlink_to(site / "work")
        with self.assertRaises(ValueError):
            remove_tree(site / "alias/job")
        self.assertTrue(job.exists())
        remove_tree(root / "srv/build/lurker/work/job")
        self.assertFalse(job.exists())
        self.assertTrue((root / "srv").is_symlink())

    def test_order_and_ownership(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        paths = [root / (f"build-2026120{i}T120000Z-" + "a"*32) for i in (2, 1)]
        for directory in paths:
            directory.mkdir(mode=0o700)
        other = root / "development"
        other.mkdir()
        link = root / ("build-20261203T120000Z-" + "b"*32)
        link.symlink_to(other)
        self.assertEqual(archives(root, "build"), paths[::-1])
        with self.assertRaises(ValueError):
            remove_tree(link)
        nested = paths[0] / "mount"
        nested.mkdir()
        with patch("os.path.ismount", side_effect=lambda p: Path(p) == nested):
            with self.assertRaises(ValueError):
                remove_tree(paths[0])
        self.assertTrue(nested.exists())
        (paths[0] / "link").symlink_to(other)
        remove_tree(paths[0])
        remove_tree(paths[0])
        self.assertTrue(other.is_dir())
        self.assertTrue(paths[1].is_dir())
