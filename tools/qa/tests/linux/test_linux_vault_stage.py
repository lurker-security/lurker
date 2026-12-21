"""Use sparse files for the Linux stage controls. No product or loop device is required."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_vault_stage import vault_stage


@unittest.skipUnless(Path('/proc/self/fd').is_dir(), 'Linux process descriptors required')
class VaultStage(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.image = root / 'image'
        self.stage = root / '.lurker-vault-dNbyJ2' / 'container'
        self.stage.parent.mkdir(mode=0o700)
        handle = self.enterContext(self.stage.open('x+b'))
        handle.truncate(536870912)
        self.stage.chmod(0o600)
        self.pid = os.getpid()
        self.fd = f'/proc/{self.pid}/fd/{handle.fileno()}'

    def read(self, **changes):
        opts = dict(descriptor=self.fd, pid=self.pid) | changes
        return vault_stage(self.image, os.getuid(), **opts)

    def test_descriptor_and_private_directory_have_the_same_identity(self):
        path, source = self.read()
        self.assertEqual(path, str(self.stage))
        self.assertEqual(source['inode'], self.stage.stat().st_ino)
        self.assertEqual(self.read(), self.read(descriptor=None))
        self.assertEqual(self.read(), self.read(stage=path))

    def test_reject_unknown_owner_descriptor_or_path(self):
        for change in ({'pid': self.pid + 1}, {'descriptor': str(self.stage)},
                       {'stage': str(self.image)}, {'descriptor': '/proc/self/fd/3'},
                       {'stage': str(self.stage.parent / '../container'), 'descriptor': None}):
            with self.subTest(**change), self.assertRaises(ValueError):
                self.read(**change)
        with self.assertRaises(ValueError):
            vault_stage(self.image, os.getuid() + 1, stage=str(self.stage))
        with patch('os.readlink', return_value=str(self.image)), self.assertRaises(ValueError):
            self.read()

    def test_reject_ambiguous_directory_and_wrong_permissions(self):
        (self.image.parent / '.lurker-vault-abcdef').mkdir()
        with self.assertRaises(ValueError):
            self.read(descriptor=None)
        self.stage.parent.chmod(0o755)
        with self.assertRaises(ValueError):
            self.read()

    def test_reject_link_or_descriptor_replacement(self):
        other = self.image.parent / 'other'
        os.link(self.stage, other)
        with self.assertRaises(ValueError):
            self.read()
        self.stage.unlink()
        self.stage.symlink_to(other)
        with self.assertRaises(ValueError):
            self.read(descriptor=None)
        with self.assertRaises(ValueError):
            self.read()
