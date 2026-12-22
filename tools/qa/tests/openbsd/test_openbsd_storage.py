from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd.openbsd_storage import observe, parse_disks, reboot_inventory_matches, vnode_nodes


class OpenbsdStorageParserControls(unittest.TestCase):
    def test_reboot_allows_only_the_new_tmp_mfs_pid(self):
        tmp = dict(source='mfs:73228', target='/tmp', type='mfs', flags=['local', 'nosuid'])
        before = dict(valid=True, mounts=[tmp], disks=[], vnodes=[], softraid={})
        new = tmp | {'source': 'mfs:53526'}
        after = before | {'mounts': [new]}
        self.assertTrue(reboot_inventory_matches(before, after))
        for row in ('changed', {}, tmp | {'source': None}):
            malformed = before | {'mounts': [row]}
            self.assertFalse(reboot_inventory_matches(malformed, malformed))
        for change in (dict(source='mfs:0'), dict(source='mfs:x'), dict(type='ffs'),
                       dict(target='/other'), dict(flags=['local'])):
            self.assertFalse(reboot_inventory_matches(before, after | {'mounts': [new | change]}))
        for name in ('disks', 'vnodes', 'softraid'):
            self.assertFalse(reboot_inventory_matches(before, after | {name: ['changed']}))
        for row in (dict(type='ffs'), dict(target='/other')):
            self.assertFalse(reboot_inventory_matches(before | {'mounts': [tmp | row]},
                                                      after | {'mounts': [new | row]}))

    def test_native_disk_names_keep_duids_and_disks_without_a_duid(self):
        self.assertEqual(parse_disks('sd0:1edd631dbc790578,fd0:\n'),
                         [{'device': 'fd0', 'duid': None}, {'device': 'sd0', 'duid': '1edd631dbc790578'}])
        for content in ('', 'sd0', 'sd0:short\n', 'sd0:1edd631dbc790578,sd0:\n', 'sd0:\n\n', 'sd0:\0', 'sd0: /extra'):
            with self.subTest(content=content), self.assertRaises(ValueError):
                parse_disks(content)

    def test_foreign_host_or_untrusted_sudo_is_rejected_before_any_query(self):
        with self.assertRaises(ValueError):
            observe('/user/selected/sudo', '/must-not-be-created')

    def test_vnode_alias_or_regular_file_cannot_be_reported_as_a_device(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('lurker_lab.suites.openbsd.openbsd_storage.root_path', return_value=Path(directory)):
            (Path(directory)/'vnd0c').write_bytes(b'not a native device')
            with self.assertRaisesRegex(ValueError, 'owner or type'):
                vnode_nodes()


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD mount, vnode and softraid observations are required')
class NativeOpenbsdStorageControls(unittest.TestCase):
    def test_two_readonly_native_snapshots_compare_equal_without_configuring_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = observe('/usr/local/bin/sudo', root/'first')
            second = observe('/usr/local/bin/sudo', root/'second')
            self.assertEqual(first, second)
            self.assertTrue(first['valid'])
            self.assertTrue(first['vnodes'])
            self.assertTrue(first['nodes'])
            self.assertEqual(first['softraid']['controller'], 'softraid0')
