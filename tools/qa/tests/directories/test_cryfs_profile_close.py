import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.directories.cryfs_profile_close import UNMOUNT, assigned_mount, close_profile_mount, profile_mount_options
from lurker_lab.common.mount_paths import mount_root_metadata


class CryfsProfileCloseTests(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = private / 'vault'
        self.target = private / 'mount'
        self.target.mkdir(mode=0o700)
        self.underlay = mount_root_metadata(self.target.lstat())
        self.native = {'system': 'FreeBSD', 'filesystem': 'fusefs.cryfs', 'source': f'cryfs@{self.source}', 'readonly': True,
                       'root': {'uid': os.getuid()}, 'mountpoint': str(self.target), 'fsid_authority': 'descriptor'}
        self.child = Mock()
        self.child.poll.return_value = None

    def test_normal_close_verifies_the_exact_read_only_mount_and_waits_for_cryfs(self):
        probe = Mock()
        probe.read_mount.return_value = self.native
        probe.mount_present.side_effect = (False, True, False)
        self.child.wait.return_value = 0
        with (patch('os.path.ismount', side_effect=AssertionError('read the native mount table')),
              patch('subprocess.run', return_value=SimpleNamespace(returncode=0)) as command):
            self.assertEqual(close_profile_mount(probe, self.source, self.target, self.underlay, self.child), 0)
        self.assertEqual(command.call_args.args[0], [UNMOUNT, str(self.target)])
        self.assertEqual(probe.read_mount.call_count, 2)
        self.assertEqual(probe.mount_present.call_count, 3)
        self.child.wait.assert_called_once_with(timeout=20)

    def test_unrelated_or_changed_mount_cannot_reach_normal_close(self):
        for readings in ((self.native | {'source': 'cryfs@/unrelated'},),
                         (self.native | {'readonly': False},),
                         (self.native, self.native | {'mount_id': 'different'})):
            probe = Mock()
            probe.read_mount.side_effect = readings
            probe.mount_present.return_value = True
            with (self.subTest(readings=readings),
                  patch('subprocess.run') as command, self.assertRaises(ValueError)):
                close_profile_mount(probe, self.source, self.target, self.underlay, self.child)
            command.assert_not_called()

    def test_netbsd_requires_the_original_native_puffs_source_with_normal_options(self):
        source = Path('/srv/build/lurker/protected/lab/netbsd-plain-ffs/fixture/vault')
        native = {'system': 'NetBSD', 'filesystem': ('puffs|cryfs@' + str(source))[:31],
                  'source': '/dev/puffs', 'readonly': False}
        self.assertTrue(assigned_mount(native, source))
        self.assertFalse(assigned_mount(native | {'readonly': True}, source))
        self.assertFalse(assigned_mount(native, Path('/other/mount/vault')))
        self.assertEqual(profile_mount_options('NetBSD'), [])
        self.assertEqual(profile_mount_options('FreeBSD'), ['-o', 'ro'])
