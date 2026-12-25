import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import BSDVeraCryptKeyfile, PAYLOAD, bsd_veracrypt_keyfile_recipe


class BSDVeraCryptKeyfileTests(unittest.TestCase):
    def test_dragonfly_releases_only_a_verified_idle_image_and_mountpoint(self):
        with tempfile.TemporaryDirectory() as directory, patch(
                'lurker_lab.suites.dragonfly.dragonfly_smoke.capture_state') as observe:
            point = Path(directory) / 'short/mnt'
            point.mkdir(parents=True)
            vault = Mock(case=Mock(retained=[]), identity=Mock(system='DragonFly'),
                         mountpoint=str(point), leaf=mount_root_metadata(point.stat()),
                         source=Path(directory) / 'image', after_reboot=False)
            vault.released.return_value = True
            vault.release_files.return_value = dict(clean=True)
            for result in (dict(valid=False), dict(valid=True, processes=[42]), dict(valid=True)):
                observe.return_value = None, result
                self.assertFalse(BSDVeraCryptKeyfile.cleanup(vault)['clean'])
                self.assertTrue(point.exists())
                vault.release_files.assert_not_called()
            self.assertEqual(observe.call_args.kwargs['references'], (vault.source, point))
            observe.return_value = None, dict(valid=True, processes=[])
            self.assertTrue(BSDVeraCryptKeyfile.cleanup(vault)['clean'])
            self.assertFalse(point.parent.exists())
            vault.release_files.assert_called_once()

    def test_native_keyfile_sequence_consumes_its_frozen_assertions(self):
        for host, filesystem in (('freebsd', 'ufs2'), ('openbsd', 'ufs2'), ('dragonflybsd', 'hammer2')):
            with self.subTest(host=host), tempfile.TemporaryDirectory() as directory:
                recipe = bsd_veracrypt_keyfile_recipe(host)
                case = Mock(work=Path(directory), recipe=recipe)
                expected = iter(recipe['assertions'][3:-1])

                def check(identifier, observed):
                    step = next(expected)
                    self.assertEqual(identifier, step['id'])
                    self.assertEqual(observed, step['expected'])

                def keyfile_command(label, action, keyfile):
                    check(label + '-terminal-protocol', True)
                    if action == 'changed-keyfile':
                        return {'exit': 1, 'diagnostics': {'no-key': True}}
                    return {'exit': 0}

                case.check.side_effect = check
                case.command.side_effect = lambda identifier, *args: check(identifier, 0)
                lifecycle = BSDVeraCryptKeyfile.__new__(BSDVeraCryptKeyfile)
                lifecycle.case, lifecycle.environment = case, {}
                lifecycle.close_argv = Mock(return_value=['/installed/cli', 'close', '/tmp/owned/mnt'])
                lifecycle.keyfile_command = Mock(side_effect=keyfile_command)
                lifecycle.source_record = Mock(return_value={'device': 1, 'inode': 2})
                lifecycle.image_hash = Mock(return_value='original-ciphertext')
                lifecycle.observe = Mock(return_value={'source': '/dev/original'})
                lifecycle.released = Mock(return_value=True)
                lifecycle.payload = Mock(return_value=hashlib.sha256(PAYLOAD).hexdigest())
                with patch('lurker_lab.suites.bsd.bsd_veracrypt_keyfile.native_veracrypt_filesystem',
                           return_value={'filesystem': filesystem, 'id': 'original-filesystem'}):
                    lifecycle.exercise()
                self.assertEqual(list(expected), [])
                self.assertEqual([call.args[2][0].name for call in lifecycle.keyfile_command.call_args_list],
                                 ['original.bin', 'clone.bin', 'changed.bin', 'clone.bin'])
