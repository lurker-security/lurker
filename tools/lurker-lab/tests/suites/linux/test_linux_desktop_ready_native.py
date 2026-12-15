"""Verify the readiness read's exact native effect on assigned Linux build hosts."""

import json
import platform
import unittest

from lurker_lab.suites.linux.linux_desktop_ready import prepare_desktop_inventory
from lurker_lab.suites.linux.linux_state import storage_state


@unittest.skipUnless(platform.system() == 'Linux', 'native Linux mount observation is required')
class NativeLinuxDesktopReadinessTests(unittest.TestCase):
    def test_readiness_preserves_devices_and_is_idempotent_after_the_existing_automount_settles(self):
        before = storage_state()
        observation = prepare_desktop_inventory()
        after = storage_state()
        self.assertIs(observation['ready'], True)
        self.assertEqual(before['devices'], after['devices'])
        self.assertEqual(before['mount_namespace'], after['mount_namespace'])
        self.assertEqual([row for row in before['mounts'] if row not in after['mounts']], [])
        added = [row for row in after['mounts'] if row not in before['mounts']]
        self.assertLessEqual(len(added), 1)
        if added:
            self.assertTrue(observation['binfmt_automount'])
            self.assertEqual((added[0]['mountpoint'], added[0]['filesystem'], added[0]['source'], added[0]['root']),
                             ('/proc/sys/fs/binfmt_misc', 'binfmt_misc', 'binfmt_misc', '/'))
        repeated = prepare_desktop_inventory()
        self.assertEqual(repeated, observation)
        self.assertEqual(storage_state(), after)
        print(json.dumps({'native_desktop_inventory_ready': True, 'binfmt_automount_present': observation['binfmt_automount'],
                          'existing_automount_activated': bool(added), 'repeat_unchanged': True}, sort_keys=True))
