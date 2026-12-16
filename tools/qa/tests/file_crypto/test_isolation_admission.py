from contextlib import ExitStack
import copy
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_startup import admit_confined_child


class ConfinedAdmissionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.run = Path(temporary.name)
        self.account = SimpleNamespace(pw_uid=1001, pw_gid=1002)
        self.claim = {'lock': {'token': 'a'*32}}
        self.prepared = {'root': '/protected/root', 'tree': [
            {'path': '/', 'device': 1, 'inode': 2, 'mode': stat.S_IFDIR | 0o755},
            {'path': '/bin/fixture', 'mode': stat.S_IFREG | 0o755},
            {'path': '/dev/null', 'mode': stat.S_IFCHR | 0o666}]}
        self.proof = {'schema': 1, 'pid': 123, 'uid': 1001, 'gid': 1002, 'groups': [], 'supplementary_groups': [],
                      'root': {'device': 1, 'inode': 2}, 'cwd': '/work', 'terminal': True,
                      'administrator_removed': True, 'exec_descriptors': [0, 1, 2]}
        self.process = {'pid': 123, 'signature': 'native birth', 'signature_tz': 'UTC'}
        self.references = {'root_users': {'processes': [123]}}
        self.incoming, self.outgoing = os.pipe()
        self.addCleanup(os.close, self.incoming)
        self.addCleanup(os.close, self.outgoing)
        os.set_blocking(self.incoming, False)

    def controls(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_startup.'
        stack.enter_context(patch(module+'startup_identity', side_effect=lambda *args: copy.deepcopy(self.proof)))
        stack.enter_context(patch(module+'startup_process', return_value=self.process))
        refs = stack.enter_context(patch(module+'root_references', return_value=self.references))
        guard = stack.enter_context(patch(module+'guard_owner'))
        save = stack.enter_context(patch(module+'save_record'))
        return refs, guard, save

    def admit(self):
        return admit_confined_child(self.run, self.claim, self.prepared, 123, 99, self.outgoing, self.account, lambda _: None)

    def closed_gate(self):
        with self.assertRaises(BlockingIOError):
            os.read(self.incoming, 2)

    def test_gate_opens_once_after_native_root_and_machine_owner_receipts(self):
        refs, guard, save = self.controls()
        self.assertEqual(self.admit(), (self.proof, self.process))
        self.assertEqual(os.read(self.incoming, 2), b'X')
        self.assertEqual(refs.call_args.args[1], ['/protected/root', '/protected/root/bin/fixture'])
        guard.assert_called_once_with(self.claim['lock'])
        self.assertEqual([call.args[0].name for call in save.call_args_list],
                         ['pid.json', 'child.json', 'preexec.json', 'exec.intent.json'])

    def test_every_forged_preexec_identity_refuses_before_native_root_or_admission(self):
        refs, guard, _ = self.controls()
        for change in ({'pid': 124}, {'uid': 0}, {'gid': 0}, {'groups': [0]}, {'supplementary_groups': [0]},
                       {'root': {'device': 1, 'inode': 3}}, {'cwd': '/'}, {'terminal': False},
                       {'administrator_removed': False}, {'exec_descriptors': [0, 1, 2, 3]}, {'extra': 'field'}):
            with self.subTest(change=change):
                original = self.proof
                self.proof = self.proof | change
                with self.assertRaises(ValueError):
                    self.admit()
                self.proof = original
                self.closed_gate()
        refs.assert_not_called()
        guard.assert_not_called()

    def test_missing_native_root_proof_or_changed_owner_never_opens_gate(self):
        _, guard, save = self.controls()
        self.references['root_users']['processes'] = []
        with self.assertRaisesRegex(ValueError, 'isolated child root'):
            self.admit()
        guard.assert_not_called()
        self.references['root_users']['processes'] = [123]
        guard.side_effect = ValueError('owner changed')
        with self.assertRaisesRegex(ValueError, 'owner changed'):
            self.admit()
        self.closed_gate()
        self.assertNotIn('exec.intent.json', [call.args[0].name for call in save.call_args_list])

    def test_native_primary_group_only_is_permitted_but_extra_membership_is_not(self):
        self.controls()
        self.proof['groups'] = [self.account.pw_gid]
        self.admit()
        self.assertEqual(os.read(self.incoming, 2), b'X')
        self.proof['groups'].append(1003)
        with self.assertRaises(ValueError):
            self.admit()
        self.closed_gate()
