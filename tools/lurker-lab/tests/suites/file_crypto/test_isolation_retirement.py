from contextlib import ExitStack
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.file_crypto.isolation_retirement import retire_file_case
from lurker_lab.suites.file_crypto.isolation_root import root_tree


class FileRetirementControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.journal = Path(temporary.name).resolve()
        self.root = self.journal/'root'
        self.root.mkdir()
        (self.root/'private-output').write_bytes(b'private-control-bytes')
        self.case = self.journal/'runs/file-case'
        self.case.mkdir(parents=True)
        self.claim = {'transaction': 'a'*32, 'lock': {'uid': os.getuid()}}
        self.supervisor = {'pid': 123, 'signature': 'original birth'}
        self.owner = self.claim | {'kind': 'file-case', 'supervisor': self.supervisor, 'specification_sha256': 'b'*64}
        self.tree = root_tree(self.root)
        self.prepared = {'root': str(self.root), 'specification_sha256': 'b'*64}
        self.records = {('file-case', 'intent.json'): self.owner}
        self.saved = []

    def controls(self, *, live=False, busy=False):
        stack = ExitStack()
        self.addCleanup(stack.close)
        module = 'lurker_lab.suites.file_crypto.isolation_retirement.'
        stack.enter_context(patch(module+'root_path', side_effect=lambda path, *args: path))
        stack.enter_context(patch(module+'root_record', side_effect=lambda path: copy.deepcopy(self.records[(path.parent.name,path.name)])))
        stack.enter_context(patch(module+'inspect_execution_root', side_effect=lambda *args: (self.prepared, copy.deepcopy(self.tree))))
        observed = {'exit': 0, 'stdout': 'original birth\n', 'stderr': ''} if live else {'exit': 1, 'stdout': '', 'stderr': ''}
        stack.enter_context(patch(module+'startup_query', return_value=lambda _: observed))
        refs = stack.enter_context(patch(module+'root_references', return_value={'root': {'device': 1, 'inode': 2}, 'processes': [456] if busy else []}))
        stack.enter_context(patch(module+'save_record', side_effect=lambda path, value: self.saved.append((path.name, value))))
        return refs

    def command(self):
        run = self.case/'age-encrypt'
        run.mkdir()
        process = {'pid': 234, 'signature': 'child birth'}
        records = {'intent.json': self.claim | {'supervisor': self.supervisor}, 'pid.json': {'pid': 234},
                   'child.json': process, 'exec.intent.json': {'process': process, 'root': {key:self.tree[0][key] for key in ('device','inode')}},
                   'child-terminal.json': {'pid': 234, 'exit': 0, 'supervisor': self.supervisor, 'reaped': True}}
        for name,value in records.items():
            (run/name).touch()
            self.records[('age-encrypt',name)] = value
        return records

    def test_verified_stopped_case_removes_only_runtime_and_retains_audit_journals(self):
        self.command()
        self.controls()
        result = retire_file_case(self.journal, self.claim)
        self.assertEqual((result['state'],result['root_absent'],result['execution_started']), ('retired-file-case',True,True))
        self.assertTrue(result['private_payloads_removed'])
        self.assertFalse(self.root.exists())
        self.assertTrue(self.case.is_dir())
        self.assertEqual([name for name,_ in self.saved], ['retire.intent.json','retired.json'])

    def test_live_supervisor_or_native_user_keeps_root_and_every_private_file(self):
        self.controls(live=True)
        with self.assertRaisesRegex(ValueError, 'supervisor is live'):
            retire_file_case(self.journal,self.claim)
        self.assertEqual((self.root/'private-output').read_bytes(),b'private-control-bytes')
        self.assertEqual(self.saved,[])

    def test_independent_native_user_blocks_removal_even_after_direct_child_exit(self):
        self.command()
        self.controls(busy=True)
        with self.assertRaisesRegex(ValueError, 'native users'):
            retire_file_case(self.journal,self.claim)
        self.assertTrue(self.root.exists())
        self.assertEqual(self.saved,[])

    def test_forged_child_identity_or_unknown_exit_cannot_authorize_removal(self):
        records = self.command()
        refs = self.controls()
        for change in ({'pid':235},{'exit':None},{'reaped':False}):
            before = records['child-terminal.json']
            self.records[('age-encrypt','child-terminal.json')] = before | change
            with self.assertRaisesRegex(ValueError, 'child termination proof'):
                retire_file_case(self.journal,self.claim)
            self.assertTrue(self.root.exists())
        refs.assert_not_called()

    def test_uncertain_retirement_or_changed_case_owner_refuses(self):
        self.controls()
        marker = self.journal/'retire.intent.json'
        marker.touch()
        with self.assertRaisesRegex(ValueError, 'uncertain'):
            retire_file_case(self.journal,self.claim)
        marker.unlink()
        self.owner['transaction'] = 'c'*32
        with self.assertRaisesRegex(ValueError, 'original case owner'):
            retire_file_case(self.journal,self.claim)
        self.assertTrue(self.root.exists())
