from copy import deepcopy
import plistlib
import struct
import unittest

from lurker_lab.suites.macos.macos_image_evidence import apfs_volume, apple_image_profile, disk_image_encryption, image_topology
from lurker_lab.suites.macos.macos_image_evidence import mounted_dos_image, mounted_volume


class MacImageEvidenceControls(unittest.TestCase):
    def setUp(self):
        self.source = '/private/var/tmp/case/vault.dmg'
        self.mount = '/private/var/tmp/case/mount'
        self.uuid = 'f892bf47-0ee8-11ee-be56-0242ac120002'
        stock = {'DeviceIdentifier': 'disk0', 'Partitions': [{'DeviceIdentifier': 'disk0s1'}]}
        self.before = {'images': [], 'disks': {'all': ['disk0', 'disk0s1'], 'disks': [stock]}}
        self.current = deepcopy(self.before)
        self.current['images'].append({'image': self.source, 'devices': [
            {'device': '/dev/disk2', 'mount': None}, {'device': '/dev/disk2s1', 'mount': None}]})
        self.current['disks']['disks'].extend([
            {'DeviceIdentifier': 'disk2', 'Partitions': [{'DeviceIdentifier': 'disk2s1'}]},
            {'DeviceIdentifier': 'disk3', 'APFSPhysicalStores': ['disk2s1'],
             'APFSVolumes': [{'DeviceIdentifier': 'disk3s1', 'MountPoint': self.mount}]}])
        self.apfs = {'Containers': [{'ContainerReference': 'disk3',
            'PhysicalStores': [{'DeviceIdentifier': 'disk2s1'}],
            'Volumes': [{'DeviceIdentifier': 'disk3s1', 'Roles': [], 'FileVault': True,
                         'Locked': False, 'APFSVolumeUUID': self.uuid.upper()}]}]}
        self.info = {'MountPoint': self.mount, 'DeviceNode': '/dev/disk3s1', 'APFSContainerReference': 'disk3',
                     'FilesystemType': 'apfs', 'WritableVolume': True, 'VolumeUUID': self.uuid}

    def test_correlates_all_three_native_observations_with_exact_volume_uuid(self):
        topology = image_topology(self.current, self.before, self.source)
        volume = apfs_volume(plistlib.dumps(self.apfs), topology, encrypted=True, locked=False)
        bound = mounted_volume(plistlib.dumps(self.info), topology, volume, self.mount)
        self.assertEqual(bound['carrier'], '/dev/disk2')
        self.assertEqual(bound['uuid'], self.uuid)
        self.info['VolumeUUID'] = '6cb425be-0eee-11ee-be56-0242ac120002'
        with self.assertRaises(ValueError):
            mounted_volume(plistlib.dumps(self.info), topology, volume, self.mount)

    def test_rejects_foreign_physical_store_and_preexisting_disk(self):
        changed = deepcopy(self.current)
        changed['disks']['disks'][-1]['APFSPhysicalStores'] = ['disk2s1', 'disk0s1']
        with self.assertRaises(ValueError):
            image_topology(changed, self.before, self.source)
        self.before['disks']['all'].append('disk3')
        with self.assertRaises(ValueError):
            image_topology(self.current, self.before, self.source)

    def test_whole_image_apfs_store_is_explicit_and_must_be_new(self):
        current = deepcopy(self.current)
        current['images'][0]['devices'].pop()
        current['disks']['disks'][1].pop('Partitions')
        current['disks']['disks'][2]['APFSPhysicalStores'] = ['disk2']
        self.assertEqual(image_topology(current, self.before, self.source, allow_whole_store=True),
                         {'carrier': '/dev/disk2', 'store': 'disk2', 'container': 'disk3',
                          'volume': 'disk3s1', 'mount': self.mount})
        with self.assertRaises(ValueError):
            image_topology(current, self.before, self.source)
        self.before['disks']['all'].append('disk2')
        with self.assertRaises(ValueError):
            image_topology(current, self.before, self.source, allow_whole_store=True)

    def test_binds_exfat_to_the_new_image_and_its_native_partition(self):
        current = deepcopy(self.current)
        current['disks']['all'].extend(('disk2', 'disk2s1'))
        current['disks']['disks'].pop()
        current['images'][0]['devices'][1]['mount'] = self.mount
        details = {'MountPoint': self.mount, 'DeviceNode': '/dev/disk2s1', 'ParentWholeDisk': 'disk2',
                   'FilesystemType': 'exfat', 'WritableVolume': True, 'VolumeUUID': self.uuid.upper(),
                   'GlobalPermissionsEnabled': False}

        def observe(inventory, info, filesystem='exfat'):
            return mounted_dos_image(inventory, self.before, self.source, self.mount, plistlib.dumps(info), filesystem=filesystem)

        self.assertEqual(observe(current, details), {'carrier': '/dev/disk2', 'volume': 'disk2s1',
                         'mount': self.mount, 'uuid': self.uuid, 'permissions': False})
        for alternate in ({'ParentWholeDisk': 'disk0'}, {'FilesystemType': 'msdos'}, {'WritableVolume': False},
                          {'VolumeUUID': '0' * 32}, {'GlobalPermissionsEnabled': 0}):
            with self.subTest(alternate=alternate), self.assertRaises(ValueError):
                observe(current, details | alternate)
        fat = details | {'FilesystemType': 'msdos', 'FilesystemName': 'MS-DOS FAT32'}
        self.assertEqual(observe(current, fat, 'fat32'), observe(current, details))
        with self.assertRaises(ValueError):
            observe(current, fat | {'FilesystemName': 'MS-DOS FAT16'}, 'fat32')
        current['disks']['disks'][1]['Partitions'][0]['DeviceIdentifier'] = 'disk0s1'
        with self.assertRaisesRegex(ValueError, 'outside the original image'):
            observe(current, details)

    def test_distinguishes_disk_image_encryption_from_the_apfs_lock(self):
        self.assertTrue(disk_image_encryption(plistlib.dumps({'encrypted': True})))
        self.assertFalse(disk_image_encryption(plistlib.dumps({'encrypted': False})))
        with self.assertRaises(ValueError):
            disk_image_encryption(plistlib.dumps({'encrypted': 1}))
        topology = image_topology(self.current, self.before, self.source)
        raw = plistlib.dumps(self.apfs)
        with self.assertRaises(ValueError):
            apfs_volume(raw, topology, encrypted=False, locked=False)
        with self.assertRaises(ValueError):
            apfs_volume(raw, topology, encrypted=True, locked=True)

    def test_reads_the_native_apfs_encryption_and_migration_fields(self):
        topology = image_topology(self.current, self.before, self.source) | {'mount': None}
        volume, = self.apfs['Containers'][0]['Volumes']
        volume.update(Locked=True, Encryption=True, CryptoMigrationOn=False)
        def profile():
            return apfs_volume(plistlib.dumps(self.apfs), topology, encrypted=True, locked=True,
                               include_profile=True)['profile']

        self.assertEqual(profile(), {'encrypted': True, 'locked': True, 'encryption_migration': False, 'roles': []})
        volume.pop('CryptoMigrationOn')
        self.assertIsNone(profile()['encryption_migration'])
        volume['Encryption'] = False
        self.assertIs(profile()['encrypted'], False)

    def test_reads_the_public_apple_image_key_size_and_credential_type(self):
        header = bytearray(96)
        header[:8] = b'encrcdsa'
        struct.pack_into('>5I', header, 8, 2, 16, 5, 0x80000001, 256)
        struct.pack_into('>IQQI', header, 0x34, 512, 32768, 4096, 1)
        struct.pack_into('>IQQ', header, 0x4c, 1, 96, 616)
        self.assertEqual(apple_image_profile(header, 36864),
                         {'version': 2, 'cipher': 'aes-cbc', 'key_bits': 256, 'block_bytes': 512,
                          'credential': 'passphrase', 'key_entries': 1})
        for offset, changed in ((0x18, 128), (0x48, 2), (0x4c, 2), (0x5c, 4010)):
            original = header[:]
            struct.pack_into('>I', original, offset, changed)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                apple_image_profile(original, 36864)
        with self.assertRaises(ValueError):
            apple_image_profile(header, 36863)
