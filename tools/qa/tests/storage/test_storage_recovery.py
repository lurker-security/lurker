"""Recover a saved executor grant with inert native and product commands."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.common.records import atomic_json, json_bytes, load_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.resources import directory_id
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.storage.storage_recovery import directory_observation, release_program, resume_directory, resume_release


class StorageRecoveryTests(unittest.TestCase):
    def setUp(self):
        job = Path(self.enterContext(TemporaryDirectory())).resolve()
        recipe = storage_case_recipe('openbsd', 'R01')
        key = recipe['key']
        sha = hashlib.sha256(json_bytes(recipe)).hexdigest()
        row = dict(key=key, host='openbsd', recipe_sha256=sha, assertions=[a['id'] for a in recipe['assertions']])
        self.work = job / 'cases' / hashlib.sha256(key.encode()).hexdigest()
        self.work.mkdir(mode=0o700, parents=True)
        claim = dict(key=key, recipe_sha256=sha, plan_sha256='2' * 64, started='original')
        atomic_json(self.work / 'claim.json', claim)
        owner = dict(claim, schema=1, host='openbsd', cleanup=recipe['cleanup'], work=directory_id(self.work))
        storage = dict(transaction='original', observed=True, sequence=3, status='open', next_phase=0, retired=False)
        record = dict(owner=owner, storage=storage, pending=[], trees={}, phase='retained')
        atomic_json(self.work / 'resources.json', record)
        grant = dict(job=str(job), host='openbsd', plan_sha256=claim['plan_sha256'], key=key,
                     recipe_sha256=sha, sha256=hashlib.sha256(json_bytes(record)).hexdigest())
        opened = self.work / 'open-write'
        opened.mkdir(mode=0o700)
        atomic_json(opened / 'intent.json', dict(argv=['inert'], cwd=str(self.work), managed=True))
        atomic_json(opened / 'result.json', dict(exit=0, status='completed', retained=False, terminal_eof=True, protocol_valid=True))
        identity = dict(host_id='openbsd', system='OpenBSD', uid=os.getuid(), home=str(job), arch='x', distribution='x',
                        distribution_release='x', release='x', machine='x', boot='x', sudo='inert')
        fixture = MagicMock(transaction='original', uncertain=False)
        fixture.claim = dict(image='image', mountpoint='mnt', lock={'operation': 'round'}, transaction='original')
        fixture.state = dict(status='open', next_phase=0, current_chain={'mount': 'original'})
        fixture.mount_guard.return_value.__enter__.return_value.check.return_value = 'original'
        original = dict(claim=fixture.claim, state=fixture.state)
        self.request = dict(grant=grant, transaction=storage['transaction'], owner=fixture.claim['lock'],
                            row=row, recipe=recipe, before={'valid': True}, original=original, identity=identity,
                            preflight=dict(selected={}, environment={}), tools=str(job / 'tools.zip'), tools_sha256='', installed={})

        def native(action, cleanup):
            self.assertTrue(cleanup)
            if action == 'inspect':
                return original
            fixture.state = {'status': {'observe-close-write': 'closed', 'retire': 'retired'}[action]}
            return {'state': fixture.state}

        fixture.call.side_effect = native
        self.fixture = fixture
        self.enterContext(patch('platform.system', return_value='OpenBSD'))
        path = 'lurker_lab.suites.storage.'
        self.enterContext(patch(path + 'storage_smoke.OpenBSDStorageFixture', return_value=fixture))
        self.enterContext(patch(path + 'storage_smoke_cleanup.capture_storage', return_value=(None, {'valid': True})))
        self.verify_source = self.enterContext(patch(path + 'storage_smoke_cleanup.verify_mounted_source'))
        cli = self.enterContext(patch(path + 'storage_cli_frontend.CliStorageFrontend')).return_value
        cli.binary_keyfile = False
        cli.command_argv.return_value = ['inert']
        self.close = cli.cleanup_close
        self.close.return_value = dict(status='completed', exit=0, retained=False, protocol_valid=True)

    def test_missing_netbsd_view_requires_provider_proof_before_close(self):
        self.fixture.identity.system = 'NetBSD'
        self.fixture.claim['filesystem'] = 'exfat'
        self.fixture.probe.mount_present.return_value = False
        self.request['netbsd_probe'] = 'coordinator probe'
        self.verify_source.side_effect = ValueError('changed provider')
        with self.assertRaisesRegex(ValueError, 'changed provider'):
            resume_release(self.request)
        self.verify_source.assert_called_once_with(self.fixture, detached_program='coordinator probe')
        self.close.assert_not_called()
        self.verify_source.side_effect = None
        resume_release(self.request)
        self.close.assert_called_once_with('write')

    def test_repeat_uses_the_saved_proof_in_the_frozen_tools(self):
        tools = Path(self.request['tools'])
        self.request['tools_sha256'] = package_tools(tools)['sha256']
        proof = resume_release(self.request)
        self.close.assert_called_once_with('write')
        self.assertEqual(self.fixture.state['status'], 'retired')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', release_program()],
                                input=json_bytes(self.request), capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(load_json(result.stdout), proof)

    def test_failed_close_cannot_repeat(self):
        self.close.return_value['exit'] = 1
        with self.assertRaises(ValueError):
            resume_release(self.request)
        with self.assertRaises((ValueError, FileNotFoundError)):
            resume_release(self.request)
        self.close.assert_called_once_with('write')

    def test_stopped_worker_requires_the_same_result_and_no_started_workload(self):
        worker = self.work / 'mounted-write-worker'
        worker.mkdir(mode=0o700)
        command = dict(status='completed', exit=1, retained=False)
        atomic_json(worker / 'result.json', command)
        data = b'original observation'
        self.request['worker'] = dict(command=command, log_sha256=hashlib.sha256(data).hexdigest())
        log = worker / 'observed.log'
        log.write_bytes(b'other')
        with self.assertRaises(ValueError):
            resume_release(self.request)
        log.write_bytes(data)
        journal = self.work / 'mounted-write/write'
        journal.mkdir(parents=True)
        with self.assertRaises(ValueError):
            resume_release(self.request)
        self.close.assert_not_called()
        journal.rmdir()
        self.assertTrue(resume_release(self.request)['retired'])
        self.close.assert_called_once_with('write')

    def test_changed_native_claim_or_prior_close_stops_release(self):
        self.fixture.call.side_effect = lambda *a, **kw: {'claim': 'other'}
        with self.assertRaises(ValueError):
            resume_release(self.request)
        (self.work / 'close-write').mkdir()
        with self.assertRaises(ValueError):
            resume_release(self.request)
        self.close.assert_not_called()
        self.assertEqual(self.fixture.call.call_count, 1)

    def test_later_failed_start_does_not_reuse_the_first_mount(self):
        target = MagicMock(owner={'token': 'token'})
        key = 'freebsd/directory'
        transaction = hashlib.sha256(('token' + key).encode()).hexdigest()[:32]
        backing = dict(transaction=transaction)
        terminal = dict(exit=1, argv=['lurker', 'mount', '--method', 'cryptomator', 'vault', 'point'])
        retained = dict(kind='freebsd-preferences-backing', transaction=transaction, reason='protocol')
        records = {'preferences-prepare-backing-observation': backing, 'first-terminal': {'exit': 0},
                   'first-native-mount': {'mountpoint': str(self.work / 'payload/mount')},
                   'first-backing-observation': backing, 'wrong-terminal': terminal,
                   'wrong-backing-observation': backing, 'retained-resources': {'resources': [retained]}}
        case = dict(key=key, steps=[{'id': 'first-mount-identified', 'status': 'PASS'}],
                    evidence=['evidence/abc-' + label + '.json' for label in records])

        def read():
            return directory_observation(target, case, self.work, lambda _, label: records[label], 'V04', 'freebsd')

        self.assertEqual(read(), dict(transaction=transaction, directory=backing, mount=None, phase='wrong', terminal=terminal))
        case['evidence'].append('evidence/abc-cleanup-preferences-close-owned-command.json')
        self.assertIsNone(read())
        case['evidence'] = case['evidence'][:4]
        self.assertEqual(read()['mount'], records['first-native-mount'])

    def test_r03_before_the_fault_uses_the_existing_directory_recovery(self):
        target = MagicMock(owner={'token': 'token'})
        key = 'freebsd/R03/cryptomator/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
        transaction = hashlib.sha256(('token' + key).encode()).hexdigest()[:32]
        backing = dict(transaction=transaction)
        retained = dict(kind='freebsd-preferences-backing', transaction=transaction, reason='protocol')
        mount = {'mountpoint': str(self.work / 'payload/mount')}
        records = {'preferences-prepare-backing-observation': backing, 'write-backing-observation': backing,
                   'write-terminal': {'exit': 0}, 'write-native-mount': mount, 'retained-resources': {'resources': [retained]}}
        case = dict(key=key, steps=[{'id': 'write-mount-identified', 'status': 'PASS'}],
                    evidence=['evidence/abc-' + label + '.json' for label in records])
        result = directory_observation(target, case, self.work, lambda _, label: records[label], 'R03', 'freebsd')
        self.assertEqual(result['mount'], mount)
        self.assertNotIn('crash', result)

    def test_first_mount_without_an_observation_requires_the_original_session(self):
        target = MagicMock(owner={'token': 'token'})
        key = 'freebsd/directory'
        transaction = hashlib.sha256(('token' + key).encode()).hexdigest()[:32]
        point = self.work / 'payload/mount'
        point.parent.mkdir(mode=0o700)
        intent = self.work / 'release-storage'
        backing = dict(transaction=transaction, directory={'path': str(self.work / 'data')})
        terminal = dict(exit=0, argv=['inert'], prompts=1, process={'pid': 123},
                        started='2026-12-22T12:47:21.980Z', ended='2026-12-22T12:47:22.312Z')
        atomic_json(self.work / 'write/observation.json', terminal)
        retained = dict(kind='freebsd-preferences-backing', transaction=transaction, reason='protocol')
        records = {'preferences-prepare-backing-observation': backing, 'preferences-storage-granted': {},
                   'write-terminal': terminal, 'write-mount-error': {'problem': 'observer unavailable'},
                   'retained-resources': {'resources': [retained]}}
        case = dict(key=key, steps=[{'id': 'write-mount-identified', 'status': 'FAIL'}],
                    evidence=['evidence/abc-' + label + '.json' for label in records])

        def read():
            return directory_observation(target, case, self.work, lambda _, label: records[label], 'V02', 'freebsd')

        request = self.request | read()
        self.assertNotIn('mount', request)
        records['write-mount-error']['problem'] = '[Errno 6] Device not configured'
        self.assertIsNone(read())
        grant = dict(transaction=transaction, backend='gocryptfs', filesystem='ext4', backing=backing['directory'],
                     mountpoint=str(point), underlay={'inode': 23}, cipher={'inode': 24})
        record = dict(trees={'payload': directory_id(point.parent)}, directory=grant)
        fixture = MagicMock(transaction=transaction, backend='gocryptfs', filesystem='ext4')
        fixture.cli_argv.return_value = terminal['argv']
        fixture.backing_action.return_value = backing
        fixture.observe_mount.return_value = {'mount_id': 'original'}
        fixture.cleanup.return_value = (True, True)
        identity = MagicMock(system='FreeBSD', uid=os.getuid())
        self.enterContext(patch('lurker_lab.suites.freebsd.freebsd_preferences.FreeBSDPreferences', return_value=fixture))
        self.enterContext(patch('lurker_lab.suites.storage.storage_inventory.directory_runtime'))
        bind = self.enterContext(patch('lurker_lab.suites.directories.worker_loss.bound_worker_session'))
        session = dict(name='session-123-1797943642200000000', journal={'inode': 42},
                       worker={'pid': 30, 'birth': '10:1'}, monitor={'pid': 29, 'birth': '9:1'})
        credentials = dict(uid=identity.uid, ruid=identity.uid, svuid=identity.uid, zombie=False, birth_usec=1)
        native = {30: dict(credentials, pid=30, ppid=29, birth_sec=10),
                  29: dict(credentials, pid=29, ppid=1, birth_sec=9)}
        fixture.probe.process.side_effect = native.__getitem__

        def release():
            resume_directory(request, self.work, record, None, identity, None, intent)

        for name in ('session-124-1797943642200000000', 'session-123-1797943642400000000'):
            bind.return_value = {'name': name}
            with self.assertRaisesRegex(ValueError, 'original CLI command'):
                release()
        bind.side_effect = [session, session | {'journal': {'inode': 43}}]
        with self.assertRaisesRegex(ValueError, 'session changed'):
            release()
        record['directory'] = grant | {'mount': None}
        with self.assertRaisesRegex(ValueError, 'grant changed'):
            release()
        fixture.cleanup.assert_not_called()
        self.assertFalse(intent.exists())
        record['directory'] = grant
        for change in (dict(ppid=28), dict(birth_sec=11), dict(uid=identity.uid + 1)):
            bind.side_effect = [session, session]
            with patch.dict(native[30], change), self.assertRaisesRegex(ValueError, 'kernel did not confirm'):
                release()
            self.assertFalse(intent.exists())
            fixture.cleanup.assert_not_called()
        bind.side_effect = [session, session]
        release()
        self.assertEqual(fixture.processes, [30, 29])
        self.assertEqual(fixture.original_mount, fixture.observe_mount.return_value)
        fixture.cleanup.assert_called_once_with(request['before'])
        self.assertTrue(intent.is_dir())

    def test_only_the_observed_directory_session_can_close(self):
        point = self.work / 'payload/mount'
        point.parent.mkdir(mode=0o700)
        intent = self.work / 'release-storage'
        backing = {'directory': {'path': str(self.work / 'data')}}
        grant = dict(transaction='original', backend='cryfs', filesystem='ufs2', backing=backing['directory'],
                     mountpoint=str(point), underlay={'inode': 23}, cipher={'inode': 24}, mount={'id': 7}, processes=[3, 4])
        record = dict(trees={'payload': directory_id(point.parent)}, directory=grant)
        fixture = MagicMock(transaction='original', backend='cryfs', filesystem='ufs2')
        fixture.cli_argv.return_value = ['inert']
        fixture.backing_action.return_value = backing
        fixture.observe_mount.return_value = grant['mount']
        fixture.adapter.directory_processes.return_value = grant['processes']
        fixture.cleanup.return_value = (True, True)
        request = self.request | dict(phase='append', directory=backing, mount=grant['mount'], terminal={'argv': ['inert']})
        atomic_json(self.work / 'append/observation.json', request['terminal'])
        identity = MagicMock(system='NetBSD')
        self.enterContext(patch('lurker_lab.suites.netbsd.netbsd_preferences.NetBSDPreferences', return_value=fixture))

        def release():
            resume_directory(request, self.work, record, None, identity, None, intent)

        for key, changed in [('mount', {'id': 8}), ('processes', [5, 6]), ('mountpoint', '/other')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                record['directory'] = grant | {key: changed}
                release()
        record['directory'] = grant
        close = self.work / 'append-close-exit'
        close.mkdir()
        with self.assertRaises(ValueError):
            release()
        fixture.cleanup.assert_not_called()
        close.rmdir()
        release()
        fixture.cleanup.assert_called_once_with(request['before'])
        self.assertTrue(intent.is_dir())
