from copy import deepcopy
import plistlib
import unittest

from lurker_lab.suites.macos_image_evidence import apfs_volume, disk_image_encryption, image_topology, mounted_volume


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
