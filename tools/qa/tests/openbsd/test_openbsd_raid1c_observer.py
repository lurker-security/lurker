import os
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.layout import qa_directory
from lurker_lab.suites.openbsd.openbsd_mount import create_openbsd_reboot_mountpoint
from lurker_lab.suites.openbsd.openbsd_raid1c_observer import (administrator_raid1c_observer_source, observe_raid1c,
                                                      raid1c_exchange_disk, raid1c_member_path, raid1c_status)


LISTING = """Volume      Status               Size Device
softraid0 0 Online           66838528 sd1     RAID1C
          0 Online           66838528 0:0.0   noencl <vnd0a>
          1 Online           66838528 0:1.0   noencl <vnd1a>
"""
DEGRADED = """Volume      Status               Size Device
softraid0 0 Degraded        536600576 sd1     RAID1C
          0 Online          536600576 0:0.0   noencl <vnd0a>
          1 Offline          key disk 0:1.0   noencl <>
"""


class OpenBSDRaid1cObserverTests(unittest.TestCase):
    def test_members_must_use_the_assigned_worker_directory(self):
        frozen = {}
        exec(administrator_raid1c_observer_source().rsplit('\ntry:\n', 1)[0], frozen)
        for operation in ('round-one', 'pilot-one'):
            root = qa_directory({'test_root': '/output/custom-tests'}, operation)
            base = root / 'cases' / ('a' * 64) / 'payload' / 'mirror'
            for validate in (raid1c_member_path, frozen['raid1c_member_path']):
                for name in ('image', 'peer'):
                    self.assertEqual(validate(str(base / name), operation), base / name)
                valid = str(base / 'image')
                for invalid in (valid.replace(operation, 'round-two'), valid.replace(root.parent.name, 'qualification'),
                                valid.replace('a' * 64, 'a' * 63), valid.replace('mirror', 'mirror/..'),
                                valid.replace('custom-tests', 'custom-tests/..'), valid.replace('image', 'other')):
                    with self.subTest(path=invalid), self.assertRaises(ValueError):
                        validate(invalid, operation)

    def test_native_observer_accepts_the_o01_platform_mount_only_in_its_scope(self):
        request = {'schema': 1, 'lock': {}, 'path': '/srv/build/lurker/workspace/test/lurker-o01-abcdefgh/mnt', 'members': {'0': {}, '1': {}}}
        with patch('lurker_lab.suites.openbsd.openbsd_raid1c_observer.observe_openbsd_mount',
                   side_effect=RuntimeError('native mount check reached')) as mount:
            with self.assertRaisesRegex(RuntimeError, 'native mount check reached'):
                observe_raid1c(request)
            mount.assert_called_once_with({name: request[name] for name in ('schema', 'lock', 'path')})
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request | {'path': '/srv/build/lurker/workspace/test/lurker-o03-abcdefgh/mnt'})

    def test_online_array_identifies_two_distinct_native_members_in_order(self):
        self.assertEqual(raid1c_status(LISTING, 'sd1'),
                         {'disk': 'sd1', 'volume_bytes': 66838528, 'members': {
                             '0': {'unit': 'vnd0', 'bytes': 66838528}, '1': {'unit': 'vnd1', 'bytes': 66838528}}})
        compile(administrator_raid1c_observer_source(), 'OpenBSD RAID1C authority', 'exec')

    def test_ffs1_observation_requires_the_normal_v01_scope(self):
        request = {'schema': 1, 'lock': {}, 'path': '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt', 'members': {'0': {}, '1': {}}}
        with patch('lurker_lab.suites.openbsd.openbsd_raid1c_observer.observe_openbsd_mount',
                   side_effect=RuntimeError('native mount check reached')) as mount:
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request | {'path': '/srv/build/lurker/workspace/test/lurker-o01-abcdefgh/mnt'}, filesystem='ufs1')
            with self.assertRaisesRegex(ValueError, 'member identities'):
                observe_raid1c(request | {'members': {'0': {}}}, filesystem='ufs1')
            mount.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'native mount check reached'):
                observe_raid1c(request, filesystem='ufs1')
            mount.assert_called_once_with({name: request[name] for name in ('schema', 'lock', 'path')})
        source = administrator_raid1c_observer_source('ufs1')
        self.assertIn("FILESYSTEM='ufs1'", source)
        compile(source, 'OpenBSD RAID1C FFSv1 authority', 'exec')

    def test_reboot_handoff_is_limited_to_a_complete_v10_pair(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch('lurker_lab.suites.openbsd.openbsd_mount.TEST_ROOT', home))
        point = create_openbsd_reboot_mountpoint(os.getuid())
        request = {'schema': 1, 'lock': {'uid': os.getuid()}, 'path': str(point), 'members': {'0': {}, '1': {}}}
        with patch('lurker_lab.suites.openbsd.openbsd_raid1c_observer.observe_openbsd_mount',
                   side_effect=RuntimeError('native mount check reached')) as mount:
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request | {'path': '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt'}, allow_confirmed_reboot=True)
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request | {'path': '/var/tmp/lurker-v10-abcdefgh/mnt'}, allow_confirmed_reboot=True)
            point.parent.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request, allow_confirmed_reboot=True)
            point.parent.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'private test mount'):
                observe_raid1c(request, filesystem='ufs1', allow_confirmed_reboot=True)
            with self.assertRaisesRegex(ValueError, 'member identities'):
                observe_raid1c(request | {'members': {'0': {}}}, allow_confirmed_reboot=True)
            mount.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'native mount check reached'):
                observe_raid1c(request, allow_confirmed_reboot=True)
            mount.assert_called_once_with({name: request[name] for name in ('schema', 'lock', 'path')},
                                          allow_confirmed_reboot=True)
        source = administrator_raid1c_observer_source(allow_confirmed_reboot=True)
        self.assertIn('ALLOW_CONFIRMED_REBOOT=True', source)
        compile(source, 'OpenBSD RAID1C reboot authority', 'exec')

    def test_refuses_foreign_malformed_or_degraded_native_arrays(self):
        for listing in (LISTING.replace('RAID1C', 'CRYPTO'), LISTING.replace('vnd1a', 'vnd0a'),
                        LISTING.replace('1 Online', '1 Offline'), LISTING.replace('sd1', 'sd2'),
                        LISTING.replace('1 Online           66838528', '1 Online           1000')):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                raid1c_status(listing, 'sd1')

    def test_exchange_disk_requires_both_original_vnodes_in_their_original_slots(self):
        original = {'0': {'source': {'device': 4, 'inode': 111}}, '1': {'source': {'device': 4, 'inode': 222}}}
        other = LISTING.split('\n', 1)[1].replace('sd1', 'sd2').replace('vnd0', 'vnd2').replace('vnd1', 'vnd3')
        facts = {'vnd0': 111, 'vnd1': 222, 'vnd2': 333, 'vnd3': 444}
        with patch('lurker_lab.suites.openbsd.openbsd_raid1c_observer.vnode_backing_identity',
                   side_effect=lambda unit: {'source_device': 4, 'source_inode': facts[unit]}):
            self.assertEqual(raid1c_exchange_disk(LISTING + other, original), 'sd1')
            with self.assertRaisesRegex(ValueError, 'both original FUSE members'):
                raid1c_exchange_disk(LISTING, {'0': original['1'], '1': original['0']})
            with self.assertRaisesRegex(ValueError, 'one RAID1C disk'):
                raid1c_exchange_disk(LISTING + LISTING.split('\n', 1)[1].replace('sd1', 'sd2'), original)

    def test_exchange_observer_is_admitted_only_for_a_complete_v01_pair(self):
        request = {'schema': 1, 'lock': {}, 'path': '/srv/build/lurker/workspace/test/lurker-v01-abcdefgh/mnt', 'members': {'0': {}, '1': {}}}
        for filesystem in ('ntfs', 'exfat'):
            source = administrator_raid1c_observer_source(filesystem)
            compile(source, f'OpenBSD RAID1C {filesystem} authority', 'exec')
            with patch('lurker_lab.suites.openbsd.openbsd_raid1c_observer.observe_openbsd_mount',
                       side_effect=RuntimeError('native mount check reached')) as mount:
                with self.assertRaisesRegex(ValueError, 'private test mount'):
                    observe_raid1c(request | {'path': '/srv/build/lurker/workspace/test/lurker-o01-abcdefgh/mnt'}, filesystem=filesystem)
                with self.assertRaisesRegex(ValueError, 'member identities'):
                    observe_raid1c(request | {'members': {'0': {}}}, filesystem=filesystem)
                mount.assert_not_called()
                with self.assertRaisesRegex(RuntimeError, 'native mount check reached'):
                    observe_raid1c(request, filesystem=filesystem)

    def test_degraded_array_has_one_online_vnode_and_one_empty_offline_slot(self):
        self.assertEqual(raid1c_status(DEGRADED, 'sd1', degraded=True),
                         {'disk': 'sd1', 'volume_bytes': 536600576,
                          'members': {'0': {'unit': 'vnd0', 'bytes': 536600576}}})
        for listing in (LISTING, DEGRADED.replace('<>', '<vnd1a>'), DEGRADED.replace('1 Offline', '0 Offline'),
                        DEGRADED.replace('0 Online', '0 Offline'), DEGRADED.replace('sd1', 'sd2')):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                raid1c_status(listing, 'sd1', degraded=True)
