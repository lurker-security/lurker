from copy import deepcopy
import plistlib
import unittest

from lurker_lab.common.formats.macos_images import attachment, image_inventory, native_plist, readonly_volume


class NativeAppleImageIdentityTests(unittest.TestCase):
    def setUp(self):
        self.mount = '/Users/lab/lurker-lab/work/control/mounted'
        self.devices = [{'dev-entry': '/dev/disk12', 'content-hint': 'GUID_partition_scheme'},
                        {'dev-entry': '/dev/disk12s1', 'mount-point': self.mount}]
        self.image = {'image-path': '/Users/lab/lurker-lab/work/control/candidate.dmg', 'system-entities': self.devices}
        self.volume = {'DeviceNode': '/dev/disk12s1', 'ParentWholeDisk': 'disk12', 'MountPoint': self.mount,
                       'FilesystemType': 'hfs', 'Writable': False, 'WritableMedia': False, 'WritableVolume': False,
                       'VolumeUUID': '2A9B3D52-7A3F-34D5-8B4A-3726815B425B', 'DiskUUID': '02C849B9-DB40-4E8F-8ED7-ACED294412AE'}

    def attached(self, devices=None):
        return attachment(plistlib.dumps({'system-entities': self.devices if devices is None else devices}), self.mount)

    def test_image_and_readonly_volume_are_bound_to_the_same_devices_and_uuids(self):
        attached = self.attached()
        observed = readonly_volume(plistlib.dumps(self.volume), attached)
        self.assertTrue(observed['readonly'])
        self.assertEqual(observed['whole'], '/dev/disk12')
        self.assertEqual(observed['VolumeUUID'], self.volume['VolumeUUID'].lower())
        images = image_inventory(plistlib.dumps({'images': [self.image]}))
        self.assertEqual(images[0]['devices'], attached['devices'])
        self.assertEqual(image_inventory(plistlib.dumps({'images': []})), [])

    def test_other_devices_duplicate_devices_and_extra_mounts_cannot_be_owned(self):
        for devices in (self.devices + [{'dev-entry': '/dev/disk13'}], self.devices + [self.devices[1]],
                        [{'dev-entry': '/dev/disk12'}, {'dev-entry': '/dev/disk12s1', 'mount-point': '/Volumes/other'}],
                        self.devices + [{'dev-entry': '/dev/disk12s2', 'mount-point': '/Volumes/other'}]):
            with self.assertRaises(ValueError):
                self.attached(devices)
        with self.assertRaises(ValueError):
            image_inventory(plistlib.dumps({'images': [self.image, self.image]}))

    def test_writable_missing_identity_and_other_volume_are_rejected(self):
        for key, changed in [('Writable', True), ('WritableMedia', True), ('WritableVolume', True),
                             ('VolumeUUID', 'unknown'), ('DiskUUID', ''), ('FilesystemType', 'apfs'), ('DeviceNode', '/dev/disk13s1')]:
            volume = deepcopy(self.volume)
            volume[key] = changed
            with self.assertRaises(ValueError):
                readonly_volume(plistlib.dumps(volume), self.attached())

    def test_plist_streams_must_be_complete_and_separate_from_diagnostics(self):
        valid = plistlib.dumps({'images': []})
        for value in (b'', valid + b'diagnostic output', b'not a plist', plistlib.dumps(['not a dictionary'])):
            with self.assertRaises(ValueError):
                native_plist(value)
