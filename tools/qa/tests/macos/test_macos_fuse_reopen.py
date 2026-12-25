from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.macos.macos_directory_case import macos_directory_recipe
from lurker_lab.suites.macos.macos_fuse_reopen import MacVeraCryptReopen, fuse_reopens, macos_fuse_reopen_recipe
from lurker_lab.suites.macos.macos_ufs_rename import macos_ufs_rename_recipe
from lurker_lab.suites.storage.payload_spec import storage_sources


class MacFuseReopenControls(unittest.TestCase):
    def test_each_backend_has_the_correct_prerequisite_and_four_separate_mounts(self):
        for backend, prior in (('veracrypt', macos_ufs_rename_recipe()), ('gocryptfs', macos_directory_recipe('gocryptfs')),
                               ('cryfs', macos_directory_recipe('cryfs'))):
            with self.subTest(backend=backend):
                recipe = macos_fuse_reopen_recipe(backend)
                self.assertEqual(recipe['key'].split('/')[1:4], ['M05', backend, prior['parameters']['filesystem']])
                self.assertEqual(recipe['requires'], prior['requires'])
                self.assertEqual(recipe['parameters']['inputs'], storage_sources())
                ids = [step['id'] for step in recipe['assertions']]
                self.assertLess(ids.index('pinned-inputs-match'), ids.index('create-terminal-protocol'))
                self.assertLess(ids.index('verify-detached'), ids.index('extra-terminal-protocol'))
                self.assertLess(ids.index('extra-payload-matches'), ids.index('extra-close-exit'))
                self.assertEqual('backing-driver-retired' in ids, backend != 'veracrypt')
                self.assertEqual(ids[-2:], ['final-boot-matched', 'cleanup-complete'])

    def test_fourth_open_verifies_final_bytes_after_the_third_release(self):
        lifecycle = Mock(backend='cryfs', mountpoint='/fixture/plain', compiled={'library': '/fixture/probe'})
        lifecycle.identity = SimpleNamespace(boot='C81E5907-BC84-42B8-A8E3-0042A1B6B619')
        with (patch('lurker_lab.suites.macos.macos_fuse_reopen.reopen_boot', return_value='C81E5907-BC84-42B8-A8E3-0042A1B6B619'),
              patch('lurker_lab.suites.macos.macos_fuse_reopen.reopen_payload') as payload):
            lifecycle.attach_mock(payload, 'payload')
            fuse_reopens(lifecycle, '/fixture/source', b'inert')
        self.assertEqual([call.args[1:3] for call in payload.call_args_list],
                         [('initial', 'write'), ('append', 'append'), ('verify', 'verify'), ('extra', 'verify')])
        actions = [(step[0], step.args[0]) for step in lifecycle.mock_calls
                   if step[0] in {'terminal', 'detached_after_close', 'retire_backing'}]
        self.assertEqual(actions[-5:], [('terminal', 'verify'), ('detached_after_close', 'verify-after-close'),
                                        ('terminal', 'extra'), ('detached_after_close', 'extra-after-close'),
                                        ('retire_backing', 'directory-retire')])
        lifecycle.case.check.assert_called_with('final-boot-matched', True)

    def test_cryptomator_uses_its_own_exfat_fixture_after_package_installation(self):
        recipe = macos_fuse_reopen_recipe('cryptomator')
        self.assertEqual(recipe['key'].split('/')[1:6], ['M05', 'cryptomator', 'exfat', 'backing', 'file-backed-dir'])
        self.assertEqual(recipe['requires'][0].split('/')[1], 'B05')
        self.assertEqual(recipe['parameters']['inputs'], storage_sources())
        self.assertIn('backing-driver-retired', [step['id'] for step in recipe['assertions']])

    def test_ufs2_payload_refuses_a_different_native_device(self):
        lifecycle = object.__new__(MacVeraCryptReopen)
        lifecycle.mountpoint = '/fixture/mount'
        lifecycle.volume = {'mount_device': 7, 'native_mount': 'test on /fixture/mount (macfuse, local)'}
        mount = {'source': 'test', 'readonly': False, 'filesystem': 'macfuse', 'root': {'device': 7}}
        lifecycle.probe = Mock()
        lifecycle.probe.read_mount.return_value = mount
        self.assertEqual(lifecycle.payload_mount(), mount)
        lifecycle.probe.read_mount.return_value = mount | {'root': {'device': 8}}
        with self.assertRaisesRegex(ValueError, 'verified Mac VeraCrypt mount'):
            lifecycle.payload_mount()
