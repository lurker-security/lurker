import os
from pathlib import Path
import stat
import tempfile
from unittest import TestCase

from lurker_lab.suites.interfaces.private_temporary import sticky_directory


class PrivateTemporaryTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "private"
        self.root.mkdir(mode=0o700)

    def mode(self):
        return stat.S_IMODE(self.root.lstat().st_mode)

    def test_restores_the_private_mode_even_after_an_exception(self):
        with self.assertRaisesRegex(RuntimeError, "case failed"):
            with sticky_directory(self.root, os.getuid()) as changed:
                self.assertTrue(changed)
                self.assertEqual(self.mode(), 0o1700)
                raise RuntimeError("case failed")
        self.assertEqual(self.mode(), 0o700)

    def test_does_not_change_other_directories(self):
        link = self.root.with_name("link")
        link.symlink_to(self.root)
        for path, uid in ((link, os.getuid()), (self.root, os.getuid() + 1), (self.root / "missing", os.getuid())):
            with sticky_directory(path, uid) as changed:
                self.assertFalse(changed)
                self.assertEqual(self.mode(), 0o700)
        for mode in (0o1777, 0o1700, 0o755):
            self.root.chmod(mode)
            with sticky_directory(self.root, os.getuid()) as changed:
                self.assertFalse(changed)
                self.assertEqual(self.mode(), mode)

    def test_replacement_is_untouched(self):
        moved = self.root.with_name("moved")
        with self.assertRaises(ValueError):
            with sticky_directory(self.root, os.getuid()):
                self.root.rename(moved)
                self.root.mkdir(mode=0o700)
                self.root.chmod(0o1700)
        self.assertEqual(self.mode(), 0o1700)
        self.assertEqual(stat.S_IMODE(moved.lstat().st_mode), 0o700)
