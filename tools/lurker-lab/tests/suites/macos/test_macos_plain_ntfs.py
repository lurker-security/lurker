from copy import deepcopy
import plistlib
import unittest

from lurker_lab.suites.macos.macos_backing import IMAGE_BYTES
from lurker_lab.suites.macos.macos_image_evidence import owned_whole_image_device
from lurker_lab.suites.macos.macos_plain_ntfs import ATTACH_DEPRECATION, mounted_ntfs_volume, ntfs_attachment


class MacPlainNTFSTests(unittest.TestCase):
    def test_ntfs_attachment_accepts_the_reported_trailing_deprecation_warning(self):
        packet = plistlib.dumps({'system-entities': [{'dev-entry': '/dev/disk12', 'volume-kind': 'ttntfs'}]})
        expected = [{'device': '/dev/disk12', 'mount': None}]
        self.assertEqual(ntfs_attachment(packet), expected)
        self.assertEqual(ntfs_attachment(packet + ATTACH_DEPRECATION), expected)
        for extra in (packet, b'unknown diagnostic\n', ATTACH_DEPRECATION * 2):
            with self.subTest(extra=extra[:40]), self.assertRaisesRegex(ValueError, 'complete property list'):
                ntfs_attachment(packet + extra)

    def test_only_a_whole_raw_image_disk_can_supply_the_ntfs_backing(self):
        path = '/private/tmp/test/backing.img'
        existing = {'DeviceIdentifier': 'disk0', 'Size': 277 * IMAGE_BYTES}
        before = {'images': [], 'disks': {'all': ['disk0'], 'whole': ['disk0'], 'disks': [existing]}}
        current = {'images': [{'image': path, 'devices': [{'device': '/dev/disk2', 'mount': None}]}],
                   'disks': {'all': ['disk0', 'disk2'], 'whole': ['disk0', 'disk2'],
                             'disks': [existing, {'DeviceIdentifier': 'disk2', 'Size': IMAGE_BYTES}]}}
        self.assertEqual(owned_whole_image_device(current, before, path, IMAGE_BYTES), '/dev/disk2')
        for name, alter in (
            ('foreign attachment', lambda item: item['images'][0].update(image='/private/tmp/foreign.img')),
            ('pre-existing disk', lambda item: item['images'][0]['devices'][0].update(device='/dev/disk0')),
            ('extra slice', lambda item: item['images'][0]['devices'].append({'device': '/dev/disk2s1', 'mount': None})),
            ('different extent', lambda item: item['disks']['disks'][1].update(Size=IMAGE_BYTES * 2)),
            ('changed system disk', lambda item: item['disks']['disks'][0].update(Size=IMAGE_BYTES)),
        ):
            changed = deepcopy(current)
            alter(changed)
            with self.subTest(name=name), self.assertRaises(ValueError):
                owned_whole_image_device(changed, before, path, IMAGE_BYTES)

    def test_native_ntfs_mount_matches_the_disk_uuid_and_held_filesystem(self):
        device, path = '/dev/disk12', '/private/tmp/case/mount'
        uuid = '74746E74-6673-4000-ABF8-16531DA71CA0'
        row = f'{device} on {path} (ntfs, local, noowners, fskit, mounted by login)'
        info = {'DeviceNode': device, 'MountPoint': path, 'WritableVolume': True, 'Size': IMAGE_BYTES,
                'VolumeUUID': uuid, 'DeviceBlockSize': 512, 'GlobalPermissionsEnabled': False}
        mount = {'source': device, 'mountpoint': path, 'filesystem': 'ntfs', 'readonly': False,
                 'root': {'uid': 501, 'device': 16}}
        observation = {'row': row, 'packet': plistlib.dumps(info), 'mount': mount, 'backing_device': 9, 'uid': 501}
        self.assertEqual(mounted_ntfs_volume(device, path, IMAGE_BYTES, **observation),
                         {'uuid': uuid.lower(), 'permissions': False, 'descriptor': mount})

        for changed in ({'row': row.replace(', fskit', '')}, {'backing_device': 16},
                        {'packet': plistlib.dumps(info | {'Size': IMAGE_BYTES * 2})},
                        {'mount': mount | {'mountpoint': path + '-other'}}, {'mount': mount | {'readonly': True}}):
            with self.subTest(changed=tuple(changed)), self.assertRaises(ValueError):
                mounted_ntfs_volume(device, path, IMAGE_BYTES, **(observation | changed))
