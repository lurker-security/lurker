import unittest

from lurker_lab.suites.mounted_payload import payload_actions
from lurker_lab.suites.openbsd_raid1c_recipe import openbsd_raid1c_reboot_recipe
from lurker_lab.suites.qualification_scope import reboot_scope_keys


class OpenBSDRaid1cRebootTests(unittest.TestCase):
    def test_reboot_keeps_both_mirror_members_and_all_payload_checks(self):
        recipe = openbsd_raid1c_reboot_recipe()
        self.assertIn(recipe['key'], reboot_scope_keys('openbsd'))
        self.assertEqual(recipe['parameters']['filesystem'], 'ufs2')
        self.assertEqual(recipe['parameters']['native_profile']['member_count'], 2)
        checks = [step['id'] for step in recipe['assertions']]
        self.assertIn('created-members-and-descriptor', checks)
        for phase in ('write', 'append', 'verify'):
            start = checks.index(phase + '-original-filesystem-and-members') + 1
            actions = [f'payload-{phase}-{action}' for action in payload_actions(phase)]
            self.assertEqual(checks[start:start + len(actions)], actions)
        self.assertNotIn('append-close-exit', checks)
        self.assertNotIn('append-resources-released', checks)
        handoff = checks.index('append-volume-before-reboot')
        self.assertEqual(checks[handoff:handoff + 5], [
            'append-volume-before-reboot', 'normal-reboot-confirmed', 'reboot-installed-artifact-match',
            'original-reboot-resources-released', 'verify-terminal-protocol',
        ])
        self.assertEqual(checks[-5:], ['verify-close-exit', 'verify-resources-released', 'native-profiles-stable',
                                       'installed-source-unchanged', 'cleanup-complete'])
