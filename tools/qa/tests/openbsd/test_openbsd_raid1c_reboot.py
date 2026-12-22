import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.openbsd import openbsd_raid1c_reboot as reboot
from lurker_lab.suites.cases import CaseFailed
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.openbsd.openbsd_raid1c_case import OpenBSDRaid1c
from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import openbsd_raid1c_reboot_recipe
from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys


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

    def checkpoint(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch('pwd.getpwuid', return_value=SimpleNamespace(pw_dir=str(work))))
        fixture = Mock()
        fixture.case.recipe = {'id': 'V10'}
        fixture.identity.uid = os.getuid()
        OpenBSDRaid1c.prepare_mountpoint(fixture)
        point = fixture.target
        self.assertEqual(point.parent.parent, work)
        mirror = Mock(work=work, mountpoint=str(point), underlay=mount_root_metadata(point.lstat()), filesystem='ufs2')
        mirror.identity.boot = '100'
        mirror.identity.system = 'OpenBSD'
        mirror.identity.host_id = 'openbsd'
        self.enterContext(patch('platform.system', return_value='OpenBSD'))
        self.tracking = self.enterContext(patch('lurker_lab.suites.storage.storage_inventory.PlatformAdapter.session_tracking',
                                                 return_value='absent'))
        mirror.identity.uid = os.getuid()
        mirror.case.work = work
        mirror.case.check.side_effect = self.check_observation
        mirror.baseline = {'valid': True, 'mounts': [], 'disks': [], 'vnodes': [], 'softraid': {}}
        mirror.original_sessions = []
        mirror.original = {'image': {'inode': 10}, 'peer': {'inode': 11}}
        mirror.descriptor_record = {'inode': 12}
        mirror.descriptor_bytes = b'original mirror descriptor'
        mirror.descriptor = work / 'image.raid1c.json'
        mirror.descriptor.write_bytes(mirror.descriptor_bytes)
        mirror.create.return_value = {'image': {'member_index': 0}, 'peer': {'member_index': 1}}
        mirror.open_storage_phase.return_value = ({'filesystem': {'id': 'original'}}, {'mount': 'mounted'})
        mirror.storage_mount_unchanged.return_value = True
        self.enterContext(patch.object(reboot, 'prepare_storage_case_inputs', return_value=work))
        self.enterContext(patch.object(reboot, 'load_payload_inputs', return_value={}))
        payload = self.enterContext(patch.object(reboot, 'verify_bsd_vault_payload'))
        with self.assertRaises(reboot.RebootCasePending) as waiting:
            reboot.prepare_reboot(mirror, 'archive')
        self.assertEqual([call.args[1] for call in payload.call_args_list], ['write', 'append'])
        self.assertEqual([call.args[0] for call in mirror.close_storage_phase.call_args_list], ['write'])
        mirror.record_cleanup.assert_not_called()
        secret = (work / 'reboot-credential').read_bytes()
        packet = json.dumps(waiting.exception.request)
        self.assertNotIn(secret.decode('ascii'), packet)
        checkpoint = json.loads(packet)
        self.assertEqual(checkpoint['credential_sha256'], hashlib.sha256(secret).hexdigest())
        mirror.reset_mock()
        mirror.identity.boot = '101'
        mirror.probe.mount_present.return_value = False
        mirror.sessions.return_value = []
        mirror.profiles.return_value = mirror.create.return_value
        mirror.sources = work
        mirror.identify_members.side_effect = lambda profiles: OpenBSDRaid1c.identify_members(mirror, profiles)
        mirror.record_cleanup.return_value = True
        self.enterContext(patch.object(reboot, 'capture_storage', return_value=(None, mirror.baseline)))
        return mirror, checkpoint, secret

    @staticmethod
    def check_observation(label, observed):
        if observed is not True:
            raise CaseFailed(label)

    def test_next_boot_reopens_only_the_original_mirror_and_retires_the_secret(self):
        mirror, checkpoint, password = self.checkpoint()
        reboot.verify_after_reboot(mirror, checkpoint)
        mirror.sessions.assert_not_called()
        mirror.case.add_evidence.assert_called_once_with('reboot-session-tracking', {'state': 'absent'})
        mirror.open_storage_phase.assert_called_once_with('verify', password, {'id': 'original'})
        self.assertEqual(mirror.members['0']['source'], {'inode': 10})
        self.assertEqual(mirror.members['1']['source'], {'inode': 11})
        mirror.close_storage_phase.assert_called_once()
        mirror.verify_storage_source.assert_called_once_with(checkpoint['profiles'])
        self.assertFalse((mirror.case.work / 'reboot-credential').exists())

    def test_existing_sessions_or_an_unreadable_registry_prevent_readback(self):
        mirror, checkpoint, _ = self.checkpoint()
        self.tracking.return_value = 'occupied'
        mirror.sessions.return_value = [('/old', '/mnt')]
        with self.assertRaisesRegex(CaseFailed, 'original-reboot-resources-released'):
            reboot.verify_after_reboot(mirror, checkpoint)
        mirror.sessions.assert_called_once_with('reboot-sessions-before')
        for state in ('unavailable', 'unsafe'):
            self.tracking.return_value = state
            with self.assertRaisesRegex(ValueError, 'session directory'):
                reboot.verify_after_reboot(mirror, checkpoint)
        mirror.open_storage_phase.assert_not_called()

    def test_uncertain_release_or_replaced_fixture_retains_both_members_without_reopening(self):
        mirror, checkpoint, _ = self.checkpoint()
        changes = [{'inventory': checkpoint['inventory'] | {name: ['changed']}}
                   for name in ('mounts', 'disks', 'vnodes', 'softraid')]
        changes.extend([{'boot': '101'}, {'sessions': ['stale session']}, {'underlay': {}},
                        {'profiles': checkpoint['profiles'] | {'peer': {'member_index': 0}}},
                        {'descriptor_sha256': '0' * 64}, {'credential_sha256': '0' * 64}])
        for change in changes:
            with self.subTest(change=change), self.assertRaisesRegex(CaseFailed, 'original-reboot-resources-released'):
                reboot.verify_after_reboot(mirror, checkpoint | change)
        mirror.open_storage_phase.assert_not_called()
        mirror.record_cleanup.assert_not_called()
        self.assertEqual(mirror.case.cleanup, 'retained')
        self.assertTrue((mirror.case.work / 'reboot-credential').is_file())
