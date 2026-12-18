import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.freebsd import freebsd_shutdown_cli as cli


class FreeBSDShutdownCliTests(unittest.TestCase):
    def test_commands_keep_geli_xfs_and_the_assigned_paths(self):
        mount = cli.FIXTURE_ROOT / 'request/mount point'
        create = cli.volume_command('create', cli.CLI, mount)
        self.assertEqual(create, [cli.CLI, 'create', '--method', 'geli', '--color=never', '--filesystem',
                                  'xfs', str(mount.with_name('vault.img')), '--size=512MiB'])
        self.assertEqual(cli.volume_command('mount', cli.CLI, mount)[-2:], [str(mount.with_name('vault.img')), str(mount)])
        self.assertEqual(cli.volume_command('unmount', cli.CLI, mount)[-1], str(mount.with_name('vault.img')))
        self.assertNotIn('--force', create)
        normal = cli.volume_command('create', cli.CLI, mount, case_id='V10')
        self.assertEqual(normal, [*create[:6], 'ufs2', *create[7:]])
        with self.assertRaisesRegex(ValueError, 'unknown'):
            cli.volume_command('delete', cli.CLI, mount)

    def test_create_stops_before_using_an_existing_image_or_short_filesystem(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        mount = root / 'mount'
        mount.mkdir(mode=0o700)
        with (patch.object(cli, 'FIXTURE_ROOT', root), patch.object(cli, 'root_path'),
              patch('os.path.ismount', return_value=False), patch('shutil.disk_usage') as capacity):
            capacity.return_value = SimpleNamespace(free=cli.MINIMUM_FREE - 1)
            with self.assertRaisesRegex(ValueError, 'Available'):
                cli.verify_fixture('create', mount, os.getuid())
            capacity.return_value = SimpleNamespace(free=cli.MINIMUM_FREE)
            cli.verify_fixture('create', mount, os.getuid())
            source = mount.with_name('vault.img')
            source.symlink_to(root / 'elsewhere')
            with self.assertRaisesRegex(ValueError, 'already exists'):
                cli.verify_fixture('create', mount, os.getuid())
            self.assertTrue(source.is_symlink())

    def test_lifecycle_refuses_busy_mount_or_different_image_before_cli_execution(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        mount = root / 'mount'
        mount.mkdir(mode=0o700)
        image = root / 'vault.img'
        with image.open('xb') as stream:
            stream.truncate(cli.IMAGE_BYTES)
        image.chmod(0o600)
        with (patch.object(cli, 'FIXTURE_ROOT', root), patch.object(cli, 'root_path'),
              patch('os.path.ismount', return_value=False) as mounted):
            cli.verify_fixture('mount', mount, os.getuid())
            with self.assertRaisesRegex(ValueError, 'is not mounted'):
                cli.verify_fixture('unmount', mount, os.getuid())
            mounted.return_value = True
            cli.verify_fixture('unmount', mount, os.getuid())
            with self.assertRaisesRegex(ValueError, 'empty and unmounted'):
                cli.verify_fixture('mount', mount, os.getuid())
            image.chmod(0o644)
            with self.assertRaisesRegex(ValueError, '512 MiB file'):
                cli.verify_fixture('unmount', mount, os.getuid())
