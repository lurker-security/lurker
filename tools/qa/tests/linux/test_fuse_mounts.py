import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.linux import fuse_mounts


class HomeMountTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        login = self.enterContext(patch.object(fuse_mounts, 'pwd'))
        login.getpwuid.return_value.pw_dir = str(self.root)
        self.work = self.root / 'job'
        self.work.mkdir(mode=0o700)

    def test_recovery_requires_the_original_private_parent(self):
        self.assertEqual(fuse_mounts.payload_parent(self.work), self.work / 'payload')
        record = dict(home_mount=fuse_mounts.grant_parent(self.work))
        atomic_json(self.work / 'resources.json', record)
        with patch.dict(os.environ, HOME=str(self.work)):
            parent = fuse_mounts.payload_parent(self.work)
        self.assertEqual(parent.parent, self.root / '.lurker-test')
        original = parent.rename(parent.with_name('moved'))
        parent.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            fuse_mounts.release_parent(self.work, record)
        parent.rmdir()
        parent.symlink_to(original)
        with self.assertRaises(ValueError):
            fuse_mounts.payload_parent(self.work)
        parent.unlink()
        original.rename(parent)
        fuse_mounts.release_parent(self.work, record)
        self.assertFalse(parent.exists())

    def test_release_refuses_a_live_or_nonempty_mountpoint(self):
        record = dict(home_mount=fuse_mounts.grant_parent(self.work))
        parent = fuse_mounts.assigned_parent(self.work, record)
        mount = parent / 'mount'
        mount.mkdir(mode=0o700)
        with patch.object(Path, 'is_mount', autospec=True, side_effect=lambda path: path == mount):
            with self.assertRaises(ValueError):
                fuse_mounts.release_parent(self.work, record)
        data = mount / 'retained'
        data.touch()
        with self.assertRaises(OSError):
            fuse_mounts.release_parent(self.work, record)
        self.assertTrue(data.exists())
        data.unlink()
        fuse_mounts.release_parent(self.work, record)
        self.assertFalse(parent.exists())
