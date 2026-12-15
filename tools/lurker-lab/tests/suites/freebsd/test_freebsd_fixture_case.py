"""FreeBSD case protocol controls; no native mounts or installed product credit."""

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.freebsd import freebsd_fixture_case as control
from lurker_lab.suites.storage.storage_fixture_case import StorageFixtureFailure
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe
from lurker_lab.suites.storage.sqlite_recipe import sqlite_profile_recipe


class FreeBSDFixtureCaseControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.identity = SimpleNamespace(host_id='freebsd', system='FreeBSD', uid=os.getuid(), machine='a'*64,
                                        boot='original', sudo='/usr/local/bin/sudo')
        recipe = storage_smoke_recipe('freebsd', 'S03')
        self.case = SimpleNamespace(recipe=recipe, planned={'key': recipe['key']}, plan_sha256='1'*64, status='PASS',
                                    retained=[], work=self.root, guard=Mock(), add_evidence=Mock())
        self.owner = {'schema': 1, 'token': 'b'*32, 'operation': 'fixture-control', 'machine': self.identity.machine,
                      'boot': self.identity.boot, 'uid': os.getuid(), 'host_id': 'freebsd'}
        self.enterContext(patch('platform.system', return_value='FreeBSD'))
        self.enterContext(patch.object(control, 'administrator_python', return_value='/usr/local/bin/python3.15'))
        self.compiled = self.enterContext(patch.object(control, 'compile_mount_probe', return_value={'system': 'FreeBSD'}))
        self.probe = Mock()
        self.enterContext(patch.object(control, 'NativeMountProbe', return_value=self.probe))
        self.inputs = SimpleNamespace(tools={'cc': '/usr/bin/cc'})
        self.fixture = control.FreeBSDStorageFixture(self.case, self.inputs, self.identity, {}, self.owner)
        root = self.fixture.base + '/' + self.fixture.transaction
        self.claim = {'scope': self.fixture.scope, 'lock': self.owner, 'transaction': self.fixture.transaction,
                      'image': root + '/source/image', 'source_parent': root + '/source', 'mountpoint': root + '/mnt',
                      'source': None, 'profile': None}
        self.state = {'schema': 1, 'status': 'prepared', 'next_phase': 0, 'sequence': 1, 'pending_action': None,
                      'current_chain': None, 'original_chain': None}
        self.exit = 0
        self.count = 0
        def execute(*args, **kwargs):
            self.count += 1
            path = self.root / ('response-' + str(self.count))
            path.write_bytes(json_bytes({'schema': 1, 'claim': self.claim, 'state': self.state}))
            return {'status': 'completed', 'exit': self.exit, 'log': str(path)}
        self.case.operation = Mock(side_effect=execute)
        self.case.cleanup_operation = Mock(side_effect=execute)

    def test_sqlite_keeps_native_authority_and_a_separate_transaction(self):
        recipe=sqlite_profile_recipe('freebsd');self.case.recipe=recipe;self.case.planned={'key':recipe['key']}
        fixture=control.FreeBSDStorageFixture(self.case,self.inputs,self.identity,{},self.owner)
        self.assertNotEqual(fixture.transaction,self.fixture.transaction)
        recipe['parameters']['profile']['backend']='foreign'
        with self.assertRaises(ValueError):control.FreeBSDStorageFixture(self.case,self.inputs,self.identity,{},self.owner)

    def prepare_closed(self):
        self.fixture.call('prepare')
        self.claim.update(source={'inode': 73}, profile={'format': 'geli'})
        self.state.update(status='closed', sequence=2)
        self.fixture.call('bind-source')

    def test_fixed_root_program_and_native_probe_remain_separate(self):
        self.fixture.call('prepare')
        self.compiled.assert_called_once()
        self.assertEqual(self.compiled.call_args.args[:2], (self.root / 'storage-mount-probe', '/usr/bin/cc'))
        call = self.case.operation.call_args
        self.assertEqual(call.args[1][:7], ['/usr/local/bin/sudo', '-n', '/usr/local/bin/python3.15', '-I', '-S', '-B', '-c'])
        self.assertNotIn('from lurker_lab', call.args[1][7])
        self.assertNotIn('mount-probe.so', call.args[1][7])
        self.assertEqual(json.loads(call.kwargs['control_input'])['lock'], self.owner)

    def test_native_caller_mount_is_supplied_before_open_and_used_by_payload_guard(self):
        self.prepare_closed()
        mounted = {'native': 'original-descriptor'}
        self.probe.identity.return_value = mounted
        self.state.update(status='open', sequence=3, current_chain={'source': self.claim['source'],
                          'profile': self.claim['profile'], 'mount': mounted})
        with patch.object(control, 'open_mount_directory', return_value=123), patch('os.close') as close:
            self.fixture.call('observe-open-write')
        close.assert_called_once_with(123)
        request = json.loads(self.case.operation.call_args.kwargs['control_input'])
        self.assertEqual(request['expected_mount'], mounted)
        with patch('lurker_lab.suites.storage.storage_fixture_case.MountGuard') as guard:
            self.fixture.mount_guard()
        guard.assert_called_once_with(self.claim['mountpoint'], mounted, os.getuid(), probe=self.probe)

    def test_changed_native_mount_sequence_or_pending_state_remains_uncertain(self):
        for change in ({'sequence': 2}, {'pending_action': 'prepare'}):
            self.state.update(sequence=1, pending_action=None)
            self.state.update(change)
            fixture = control.FreeBSDStorageFixture(self.case, self.inputs, self.identity, {}, self.owner)
            with self.assertRaises(StorageFixtureFailure): fixture.call('prepare')
            self.assertTrue(fixture.uncertain)
            with self.assertRaises(ValueError): fixture.call('retire')

    def test_failed_original_call_cannot_be_replayed_or_cleared_by_inspect(self):
        self.exit = 1
        with self.assertRaises(StorageFixtureFailure): self.fixture.call('prepare')
        self.exit = 0
        self.fixture.call('inspect')
        self.assertTrue(self.fixture.uncertain)
        with self.assertRaises(ValueError): self.fixture.call('retire')

    def test_changed_source_and_cleanup_force_or_create_are_refused(self):
        self.prepare_closed()
        self.claim['source'] = {'inode': 74}
        with self.assertRaises(StorageFixtureFailure): self.fixture.call('verify-closed')
        self.assertTrue(self.fixture.uncertain)
        for action in ('prepare', 'bind-source', 'observe-open-write', 'force'):
            with self.assertRaises(ValueError): self.fixture.call(action, cleanup=True)

    def test_failed_caller_mount_observation_blocks_root_request_and_cleanup(self):
        self.prepare_closed()
        self.case.operation.reset_mock()
        self.probe.identity.side_effect = ValueError('native descriptor unavailable')
        with patch.object(control, 'open_mount_directory', return_value=123), patch('os.close'), self.assertRaises(ValueError):
            self.fixture.call('observe-open-write')
        self.assertTrue(self.fixture.uncertain)
        self.case.operation.assert_not_called()
        with self.assertRaises(ValueError): self.fixture.call('retire', cleanup=True)
