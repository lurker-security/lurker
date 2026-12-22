"""Check the installed RAID1C commands with synthetic observations."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
from lurker_lab.suites.openbsd.openbsd_raid1c_case import OpenBSDRaid1c
from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import (
    openbsd_raid1c_input_refusal_recipe, openbsd_raid1c_lifecycle_recipe,
    openbsd_raid1c_passphrase_recipe, openbsd_raid1c_survivor_recipe,
)


class OpenBSDRaid1cCaseTests(unittest.TestCase):
    def setUp(self):
        mirror = self.mirror = object.__new__(OpenBSDRaid1c)
        mirror.image, mirror.target = Path('/case/image'), Path('/case/mnt')
        mirror.binary, mirror.sudo = '/usr/local/bin/lurker', ['/usr/local/bin/sudo', '-n', '--']
        mirror.native = Mock()
        self.snapshot = {'mount': {'source': '/dev/sd2a'}}
        self.row = {'kind': 'Vault', 'method': 'raid1c', 'backend': 'raid1c', 'state': 'Mounted',
                    'source_path': '/case/image', 'mountpoint': '/case/mnt', 'mapper_path': '/dev/sd2a',
                    'filesystem_type': 'ffs', 'privilege_mode': 'privileged', 'effective_mode': 'privileged',
                    'suspended': False, 'readonly': False}

    def test_source_and_mount_status_refer_to_one_native_pair(self):
        mirror = self.mirror
        mirror.native.return_value = json_bytes(self.row)
        self.assertTrue(mirror.session_status_matches(self.snapshot))
        self.assertEqual(mirror.native.call_args_list, [
            call('status-source', [mirror.binary, 'session', 'status', '/case/image', '--json', '--color=never']),
            call('status-mount', [mirror.binary, 'session', 'status', '/case/mnt', '--json', '--color=never']),
        ])
        for row in ([self.row], {}, self.row | {'method': 'softraid'}, self.row | {'readonly': 0},
                    self.row | {'mapper_path': '/dev/sd3a'}, self.row | {'state': 'Opened'}):
            with self.subTest(row=row):
                mirror.native.return_value = json_bytes(row)
                self.assertFalse(mirror.session_status_matches(self.snapshot))
        mirror.native.side_effect = [json_bytes(self.row), json_bytes(self.row | {'mapper_name': 'other'})]
        self.assertFalse(mirror.session_status_matches(self.snapshot))

    def test_only_o01_checks_status_then_closes_by_source(self):
        recipe = openbsd_raid1c_lifecycle_recipe()
        checks = [step['id'] for step in recipe['assertions']]
        offset = checks.index('session-status-matches')
        self.assertEqual(checks[offset-1:offset+2], ['reopened-payload-match', 'session-status-matches', 'reopen-close-exit'])
        for other in (openbsd_raid1c_passphrase_recipe(), openbsd_raid1c_survivor_recipe('primary-survives')):
            self.assertNotIn('session-status-matches', [step['id'] for step in other['assertions']])
        mirror = self.mirror
        mirror.case, mirror.environment, mirror.released = Mock(), {}, Mock(return_value=True)
        mirror.close('closed', 'reopen-close-exit', 'reopen-resources-released', by_source=True)
        mirror.case.command.assert_called_once_with(
            'reopen-close-exit', [*mirror.sudo, mirror.binary, 'close', '--method', 'raid1c', '/case/image'],
            mirror.case.work, {})
        mirror.released.assert_called_once_with('closed')
        self.assertEqual(mirror.close_argv(), [*mirror.sudo, mirror.binary, 'unmount', '--method', 'raid1c', '/case/mnt'])

    def test_o03_requires_the_correct_diagnostic_and_exit_code_for_each_refusal(self):
        mirror = self.mirror
        mirror.environment, mirror.inputs = {}, Mock()
        mirror.hashes, mirror.released, mirror.private_record = Mock(), Mock(return_value=True), Mock()
        status = dict(protocol_valid=True, status='completed', argv=[], duration_ms=0, published_log='command.log')
        for code, correct, accepted in ((1, True, True), (1, False, False), (True, True, False),
                                        (2, True, False), (101, True, False), (-11, True, False)):
            with self.subTest(exit=code, correct=correct), tempfile.TemporaryDirectory() as root:
                mirror.sources = Path(root) / 'mirror'
                mirror.case = Mock(recipe=openbsd_raid1c_input_refusal_recipe())
                rules = mirror.case.recipe['parameters']['private_diagnostics']
                diagnostics = [
                    terminal_diagnostics(b'RAID1C members must have distinct, non-empty paths.', rules['duplicate-member']),
                    terminal_diagnostics(b'Keyfile authentication is supported for LUKS, VeraCrypt, GELI and PEFS only.',
                                         rules['crypto-keyfile']),
                ]
                if not correct:
                    diagnostics.reverse()
                mirror.case.private_operation.side_effect = [status | dict(exit=code, diagnostics=row) for row in diagnostics]
                mirror.refuse_member_and_keyfile()
                for label in ('duplicate-member', 'crypto-keyfile'):
                    mirror.case.check.assert_any_call(label + '-refused', accepted)

    def test_storage_requires_synchronous_writes_only_for_ffs(self):
        mirror = self.mirror
        mirror.mountpoint = str(mirror.target)
        mirror.identity = Mock(uid=1001)
        mirror.terminal, mirror.probe = Mock(), Mock()
        for filesystem, flags, accepted in (('ufs1', ['synchronous'], True), ('ufs2', ['local'], False),
                                            ('ntfs', None, True), ('exfat', None, True)):
            with self.subTest(filesystem=filesystem):
                mirror.case, mirror.filesystem = Mock(), filesystem
                mount = dict(root=dict(uid=1001, gid=os.getgid(), mode=0o40700), source='/dev/sd2a',
                             filesystem='ffs' if flags else 'fuse', mountpoint=mirror.mountpoint, readonly=False)
                mirror.probe.read_mount.return_value = mount | {'mount_id': 'fsid:123'}
                mirror.observe_open = Mock(return_value={'mount': mount | dict(fsid='123', flags=flags),
                                           'filesystem': {'filesystem': filesystem}, 'array': {'vnodes': ['0', '1']}})
                mirror.open_storage_phase('append', b'fixture', None)
                mirror.case.check.assert_called_once_with('append-original-filesystem-and-members', accepted)
