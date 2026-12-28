"""Use sparse files for the Linux stage controls. No product or loop device is required."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_vault_stage import vault_stage, vault_target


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


    def test_native_format_binds_the_original_descriptor(self):
        stage, source = self.read()
        args = [b'cryptsetup', b'luksFormat', os.fsencode(self.fd)]
        params = (args, {'pid': self.pid}, stage, source, 'format', {'uid': os.getuid()})
        self.assertEqual(vault_target(*params, prompt=self.fd), self.fd)
        with self.assertRaises(ValueError):
            vault_target(*params, prompt='/proc/15/fd/5')
        with self.assertRaises(ValueError):
            vault_target(args[:-1], *params[1:])

    def test_only_the_original_writable_autoclear_loop_can_initialize(self):
        stage, source = self.read()
        args = [b'cryptsetup', b'open', b'/dev/loop42', b'lurker_name']
        params = (args, {'pid': self.pid}, stage, source, 'initialize', {'uid': os.getuid()})
        with patch('lurker_lab.suites.linux.linux_vault_stage.observe_linux_loop') as loop:
            loop.return_value = dict(readonly=False, autoclear=True)
            self.assertEqual(vault_target(*params, prompt=stage), '/dev/loop42')
            self.assertEqual(loop.call_args.args[0]['expected_image'], source)
            with self.assertRaises(ValueError):
                vault_target(*params, prompt='/dev/loop9')
            for change in (dict(readonly=True), dict(autoclear=False)):
                loop.return_value = dict(readonly=False, autoclear=True) | change
                with self.assertRaises(ValueError):
                    vault_target(*params, prompt='/dev/loop42')
