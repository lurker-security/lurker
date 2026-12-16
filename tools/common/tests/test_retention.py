"""Only owned operation trees may be retired."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.retention import archives, remove_tree


class RemovalTests(unittest.TestCase):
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
