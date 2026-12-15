from copy import deepcopy
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_desktop_ready import prepare_desktop_inventory


class LinuxDesktopInventoryPreparationTests(unittest.TestCase):
    def setUp(self):
        self.automount = {'mountpoint': '/proc/sys/fs/binfmt_misc', 'filesystem': 'autofs',
                          'source': 'systemd-1', 'root': '/'}
        self.active = self.automount | {'filesystem': 'binfmt_misc', 'source': 'binfmt_misc'}
        self.platform = patch('lurker_lab.suites.linux.linux_desktop_ready.platform.system', return_value='Linux')
        self.platform.start()
        self.addCleanup(self.platform.stop)

    def test_missing_automount_does_not_read_or_activate_a_service(self):
        unrelated = self.automount | {'mountpoint': '/network/share'}
        with patch('lurker_lab.suites.linux.linux_desktop_ready._mounts', return_value=[unrelated]), \
             patch('lurker_lab.suites.linux.linux_desktop_ready._status', side_effect=AssertionError('must not read')):
            value = prepare_desktop_inventory()
        self.assertEqual(value, {'schema': 1, 'ready': True, 'binfmt_automount': False, 'binfmt_status': None})

    def test_existing_native_automount_is_observed_before_and_after_its_status_read(self):
        before = [self.automount]
        frozen = deepcopy(before)
        events = []

        def mounts():
            events.append('mounts')
            return before if len(events) == 1 else [self.automount, self.active]

        def status():
            events.append('status')
            return 'enabled'

        with patch('lurker_lab.suites.linux.linux_desktop_ready._mounts', side_effect=mounts), \
             patch('lurker_lab.suites.linux.linux_desktop_ready._status', side_effect=status):
            value = prepare_desktop_inventory()
        self.assertTrue(value['ready'] and value['binfmt_automount'])
        self.assertEqual(events, ['mounts', 'status', 'mounts'])
        self.assertEqual(before, frozen)

    def test_unexpected_or_duplicate_automount_is_refused_before_status_read(self):
        for rows in ([self.automount | {'source': 'other'}], [self.automount, self.automount]):
            with self.subTest(rows=rows), \
                 patch('lurker_lab.suites.linux.linux_desktop_ready._mounts', return_value=rows), \
                 patch('lurker_lab.suites.linux.linux_desktop_ready._status', side_effect=AssertionError('must not read')):
                with self.assertRaisesRegex(ValueError, 'expected native service'):
                    prepare_desktop_inventory()

    def test_failed_or_unobservable_activation_is_not_ready(self):
        for status, after in (('unknown', [self.automount]), ('enabled', [self.automount]),
                              ('enabled', [self.active, self.active])):
            with self.subTest(status=status, after=after), \
                 patch('lurker_lab.suites.linux.linux_desktop_ready._mounts', side_effect=[[self.automount], after]), \
                 patch('lurker_lab.suites.linux.linux_desktop_ready._status', return_value=status):
                with self.assertRaises(ValueError):
                    prepare_desktop_inventory()
