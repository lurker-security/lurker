import stat
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_devices import FILE_DEVICE_MODES, create_file_devices, device_tree_records, native_file_devices


class IsolationDeviceControls(unittest.TestCase):
    def records(self):
        return [{'path': path, 'device': 100, 'inode': index+1, 'rdev': index+200,
                 'mode': stat.S_IFCHR | mode, 'uid': 0, 'gid': 0, 'links': 1,
                 'source': {'path': path, 'canonical': path, 'device': 101, 'inode': index+20,
                            'rdev': index+200, 'mode': stat.S_IFCHR | 0o666, 'uid': 0, 'gid': 0}}
                for index, (path, mode) in enumerate(FILE_DEVICE_MODES.items())]

    def test_device_selection_is_complete_fixed_and_bound_to_native_sources(self):
        records = self.records()
        self.assertEqual(set(device_tree_records(records)), set(FILE_DEVICE_MODES))
        records[2]['source']['canonical'] = '/dev/random'
        self.assertEqual(len(device_tree_records(records)), 4)
        self.assertEqual(device_tree_records([]), {})

    def test_nondevice_paths_owners_modes_links_and_device_numbers_are_rejected(self):
        for change in ({'path': '/dev/sda'}, {'uid': 1001}, {'gid': 5}, {'links': 2}, {'inode': 0},
                       {'rdev': -1}, {'rdev': 2**64}, {'mode': stat.S_IFBLK | 0o666}, {'extra': 'invalid'}):
            records = self.records()
            records[0].update(change)
            with self.assertRaises(ValueError):
                device_tree_records(records)
        for field, value in (('canonical', '/dev/sda'), ('rdev', 999), ('uid', 1001), ('mode', stat.S_IFREG | 0o666)):
            records = self.records()
            records[0]['source'][field] = value
            with self.assertRaises(ValueError):
                device_tree_records(records)

    def test_missing_duplicate_or_excessive_nodes_cannot_seal_a_runtime(self):
        records = self.records()
        for changed in (records[:3], records*2, [records[0]]*4, {}, None):
            with self.assertRaises(ValueError):
                device_tree_records(changed)

    def test_unprivileged_creation_refuses_before_inspecting_or_mutating_any_descriptor(self):
        with patch('os.geteuid', return_value=1001), patch('os.mkdir') as create:
            with self.assertRaisesRegex(ValueError, 'native administrator'):
                create_file_devices(-1)
            create.assert_not_called()

    def test_current_native_fixed_devices_are_read_only_metadata_observations(self):
        before = native_file_devices()
        self.assertEqual([record['path'] for record in before], list(FILE_DEVICE_MODES))
        self.assertTrue(all(stat.S_ISCHR(record['mode']) and record['uid'] == 0 for record in before))
        self.assertEqual(native_file_devices(), before)
