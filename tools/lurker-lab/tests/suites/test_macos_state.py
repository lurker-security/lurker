from copy import deepcopy
import plistlib
import unittest

from lurker_lab.suites.macos.macos_state import disk_inventory


UUID = 'd1a24042-6309-4ed3-bb3d-0221a6ed5796'


def topology():
    return {'AllDisks': ['disk0', 'disk0s1', 'disk1', 'disk1s1'], 'WholeDisks': ['disk0', 'disk1'],
            'AllDisksAndPartitions': [
                {'DeviceIdentifier': 'disk0', 'Content': 'GUID_partition_scheme', 'Size': 65536,
                 'Partitions': [{'DeviceIdentifier': 'disk0s1', 'Content': 'Apple_APFS', 'Size': 60000, 'DiskUUID': UUID}]},
                {'DeviceIdentifier': 'disk1', 'Content': 'Apple_APFS_Container', 'Size': 60000,
                 'APFSPhysicalStores': [{'DeviceIdentifier': 'disk0s1'}],
                 'APFSVolumes': [{'DeviceIdentifier': 'disk1s1', 'VolumeName': 'Data', 'VolumeUUID': UUID,
                                  'MountPoint': '/', 'OSInternal': False, 'Size': 4096, 'CapacityInUse': 2048, 'MountedSnapshots': []}]}]}


class MacStorageTopologyTests(unittest.TestCase):
    def parse(self, value):
        return disk_inventory(plistlib.dumps(value))

    def test_apfs_usage_does_not_change_disk_identity_but_geometry_and_mounts_do(self):
        original = topology()
        before = self.parse(original)
        changed = deepcopy(original)
        volume = changed['AllDisksAndPartitions'][1]['APFSVolumes'][0]
        volume.update(Size=8192, CapacityInUse=16384)
        self.assertEqual(self.parse(changed), before)
        volume['MountPoint'] = '/Volumes/changed'
        self.assertNotEqual(self.parse(changed), before)
        changed = deepcopy(original)
        changed['AllDisksAndPartitions'][0]['Size'] += 4096
        self.assertNotEqual(self.parse(changed), before)
        self.assertNotIn('Size', before['disks'][1]['APFSVolumes'][0])
        self.assertEqual(before['disks'][1]['APFSPhysicalStores'], ['disk0s1'])

    def test_missing_duplicate_or_unresolved_device_identities_are_rejected(self):
        for action in (
            lambda value: value['AllDisks'].append('disk99'),
            lambda value: value['AllDisks'].append('disk0'),
            lambda value: value['AllDisksAndPartitions'][1]['APFSPhysicalStores'][0].update(DeviceIdentifier='disk99'),
            lambda value: value['AllDisksAndPartitions'][1]['APFSVolumes'][0].update(DeviceIdentifier='disk0s1'),
            lambda value: value['AllDisksAndPartitions'][1]['APFSVolumes'][0].update(MountPoint='/Volumes/../escape'),
            lambda value: value['AllDisksAndPartitions'][0].update(Size=True),
        ):
            value = topology()
            action(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.parse(value)

    def test_whole_device_filesystem_can_have_no_partition_scheme(self):
        value = topology()
        value['AllDisks'].append('disk12')
        value['WholeDisks'].append('disk12')
        device = {'DeviceIdentifier': 'disk12', 'Content': '', 'MountPoint': '/private/test/mount',
                  'OSInternal': False, 'Size': 536608768, 'VolumeName': 'Untitled'}
        value['AllDisksAndPartitions'].append(device)
        self.assertEqual(self.parse(value)['disks'][-1], device)
        value['AllDisksAndPartitions'][0]['Content'] = ''
        with self.assertRaises(ValueError):
            self.parse(value)

    def test_mounted_snapshot_identity_and_mount_are_preserved(self):
        value = topology()
        value['AllDisks'].append('disk1s1s1')
        container = value['AllDisksAndPartitions'][1]
        volume = container['APFSVolumes'][0]
        volume['MountedSnapshots'] = [{'SnapshotBSD': 'disk1s1s1', 'SnapshotUUID': UUID,
                                      'SnapshotName': 'native-snapshot', 'SnapshotMountPoint': '/', 'Sealed': 'Yes'}]
        container['APFSVolumes'].append({'DeviceIdentifier': 'disk1s1s1', 'VolumeUUID': UUID, 'MountPoint': '/'})
        result = self.parse(value)
        self.assertEqual(result['disks'][1]['APFSVolumes'][0]['MountedSnapshots'][0],
                         {'device': 'disk1s1s1', 'uuid': UUID, 'mount': '/', 'name': 'native-snapshot', 'sealed': 'Yes'})
        volume['MountedSnapshots'][0]['SnapshotUUID'] = 'ambiguous'
        with self.assertRaises(ValueError):
            self.parse(value)
