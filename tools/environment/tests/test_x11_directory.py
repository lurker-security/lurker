from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.environment import x11_directory


class X11DirectoryControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_missing_directory_is_reported_without_mutation(self):
        with patch.object(x11_directory, "DIRECTORY", self.root / "missing"):
            self.assertFalse(x11_directory.snapshot()["directory"])
        self.assertFalse(list(self.root.iterdir()))

    def test_symlink_or_login_user_owner_cannot_be_reported_as_ready(self):
        directory = self.root/'directory'; directory.mkdir(mode=0o1777)
        link = self.root/'link'; link.symlink_to(directory)
        for path in (directory, link):
            with patch.object(x11_directory, 'DIRECTORY', path):
                value = x11_directory.snapshot()
            self.assertNotEqual(value, x11_directory.EXPECTED)
        self.assertFalse(value['directory'])
