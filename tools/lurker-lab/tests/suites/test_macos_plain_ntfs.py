from copy import deepcopy
import unittest

from lurker_lab.suites.macos_backing import IMAGE_BYTES
from lurker_lab.suites.macos_image_evidence import owned_whole_image_device


class MacPlainNTFSTests(unittest.TestCase):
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
