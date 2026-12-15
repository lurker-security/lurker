"""Check the native evidence required before a Mac partition can be written."""

from copy import deepcopy
import plistlib
import unittest

from lurker_lab.suites.macos.macos_partition_evidence import (
    PARTITION_IMAGE_BYTES, macos_partition_details, macos_partition_image, macos_partition_only,
)


IMAGE = '/private/tmp/test-payload/vault.dmg'
SIZE = 700 * 1024**2
OFFSET = 64 * 1024**2
UUID = 'edb3718c-fc39-4faf-9c5c-d2043df827d5'


class MacPartitionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.before = {'images': [], 'disks': {'all': ['disk0'], 'whole': ['disk0'],
                                                'disks': [{'DeviceIdentifier': 'disk0', 'Size': 1000}]}}
        self.current = deepcopy(self.before)
        ids = ['disk2', 'disk2s1', 'disk2s2']
        self.current['images'].append({'image': IMAGE, 'devices': [{'device': '/dev/' + name, 'mount': None} for name in ids]})
        self.current['disks']['all'].extend(ids)
        self.current['disks']['whole'].append('disk2')
        self.current['disks']['disks'].append({
            'DeviceIdentifier': 'disk2', 'Content': 'GUID_partition_scheme', 'Size': PARTITION_IMAGE_BYTES,
            'Partitions': [{'DeviceIdentifier': 'disk2s1', 'Content': 'EFI', 'Size': 200 * 1024},
                           {'DeviceIdentifier': 'disk2s2', 'Content': 'Apple_HFS', 'Size': SIZE}],
        })
        self.parent = {'DeviceNode': '/dev/disk2', 'DeviceIdentifier': 'disk2', 'WholeDisk': True,
                       'Internal': False, 'VirtualOrPhysical': 'Virtual', 'WritableMedia': True,
                       'Content': 'GUID_partition_scheme', 'TotalSize': PARTITION_IMAGE_BYTES}
        self.part = {'DeviceNode': '/dev/disk2s2', 'DeviceIdentifier': 'disk2s2', 'ParentWholeDisk': 'disk2',
                     'WholeDisk': False, 'Internal': False, 'PartitionMapPartition': True, 'WritableMedia': True,
                     'Content': 'Apple_HFS', 'TotalSize': SIZE, 'PartitionMapPartitionOffset': OFFSET,
                     'DeviceBlockSize': 512, 'DiskUUID': UUID.upper()}

    def details(self, topology):
        return macos_partition_details(topology, plistlib.dumps(self.parent), plistlib.dumps(self.part), content='Apple_HFS')

    def test_admits_only_the_unmounted_data_extent_of_the_new_private_image(self):
        topology = macos_partition_image(self.current, self.before, IMAGE)
        partition = self.details(topology)
        self.assertEqual((partition['source'], partition['offset'], partition['bytes'], partition['uuid']),
                         ('/dev/disk2s2', OFFSET, SIZE, UUID))
        self.assertTrue(macos_partition_only(self.current, self.before, partition))
        self.current['disks']['all'].append('disk3')
        self.assertFalse(macos_partition_only(self.current, self.before, partition))

    def test_m06_requires_matching_readonly_hfs_mount_and_protects_unmounted_v01(self):
        mount = '/private/tmp/test-payload/mount'
        self.current['disks']['disks'][1]['Partitions'][1]['MountPoint'] = mount
        with self.assertRaises(ValueError):
            macos_partition_image(self.current, self.before, IMAGE, mounted_at=mount)
        self.current['images'][0]['devices'][2]['mount'] = mount
        with self.assertRaises(ValueError):
            macos_partition_image(self.current, self.before, IMAGE)
        topology = macos_partition_image(self.current, self.before, IMAGE, mounted_at=mount)
        self.part.update(Mounted=True, WritableVolume=False, MountPoint=mount, FilesystemType='hfs')
        with self.assertRaises(ValueError):
            self.details(topology)

        def observe():
            return macos_partition_details(topology, plistlib.dumps(self.parent), plistlib.dumps(self.part),
                                           content='Apple_HFS', mounted_at=mount)

        self.assertEqual(observe()['uuid'], UUID)
        for key, value in (('WritableVolume', True), ('Mounted', False), ('MountPoint', '/Volumes/other')):
            initial = self.part[key]
            self.part[key] = value
            with self.assertRaises(ValueError):
                observe()
            self.part[key] = initial

    def test_refuses_a_mounted_sibling_or_foreign_image(self):
        self.current['images'][0]['devices'][1]['mount'] = '/Volumes/EFI'
        with self.assertRaisesRegex(ValueError, 'one verified data partition'):
            macos_partition_image(self.current, self.before, IMAGE)
        self.current['images'][0]['devices'][1]['mount'] = None
        self.current['images'].append({'image': '/private/tmp/foreign.dmg', 'devices': []})
        with self.assertRaisesRegex(ValueError, 'one new attachment'):
            macos_partition_image(self.current, self.before, IMAGE)

    def test_refuses_real_disks_and_unsafe_partition_geometry(self):
        topology = macos_partition_image(self.current, self.before, IMAGE)
        for record, name, value in (
            (self.parent, 'VirtualOrPhysical', 'Physical'),
            (self.parent, 'Internal', True),
            (self.part, 'WholeDisk', True),
            (self.part, 'MountPoint', '/Volumes/live'),
            (self.part, 'ParentWholeDisk', 'disk0'),
            (self.part, 'PartitionMapPartitionOffset', PARTITION_IMAGE_BYTES),
            (self.part, 'DiskUUID', '00000000-0000-0000-0000-000000000000'),
        ):
            with self.subTest(name=name):
                normal = record.copy()
                record[name] = value
                with self.assertRaises(ValueError):
                    self.details(topology)
                record.clear()
                record.update(normal)
