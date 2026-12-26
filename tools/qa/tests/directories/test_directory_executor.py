"""Exercise real case processes with a private, file-backed mount table control."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.bsd.bsd_worker_loss import BSDWorkerLoss
from lurker_lab.suites.directories.directory_preferences import DirectoryPreferences
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.interfaces.private_cleanup import grant_directories
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.resources import resource_conflict


class WorkerLoss(BSDWorkerLoss, DirectoryPreferences):
    pass


class DirectoryExecutorTests(unittest.TestCase):
    def setUp(self):
        self.prepare('R02')

    def prepare(self, code):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.table = self.root / 'mount-table'
        self.events = []
        self.pid = os.getpid()
        key = key_for('debian', code)
        checks = [assertion('native-inventory-readable'), assertion('plain-btrfs-backing'),
                  assertion('close-exit', 0), assertion('detached', {'mounted': False, 'sessions': 0}),
                  assertion('plain-btrfs-retired'), assertion('native-inventory-restored'), assertion('cleanup-complete')]
        if code == 'R03':
            checks[2:2] = [assertion(label) for label in ('fault-target-exited', 'fault-close-reported', 'fault-session-removed')]
        recipe = dict(key=key, id=code, operation='linux-preferences', timeout_seconds=5, cleanup='release-owned-storage',
                      artifact_kind='installed', assertions=checks)
        row = dict(host='debian', key=key, assertions=[item['id'] for item in checks],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=30)))
        self.case = Case(plan, row, recipe, '1' * 64, self.root / 'facts', self.root / 'work', '2' * 64)
        self.case.cleanup_operation = Mock(side_effect=self.close)
        fixture = WorkerLoss if code == 'R03' else DirectoryPreferences
        self.life = life = fixture.__new__(fixture)
        life.inputs, life.environment, life.identity = None, {}, SimpleNamespace(host_id='debian')
        life.cli, life.backend, life.filesystem = 'lurker', 'cryfs', 'btrfs'
        life.transaction = 'fixture'
        life.private_trees = ('home', 'tmp', 'payload')
        life.case, life.point = self.case, self.case.work / 'payload/mount'
        life.vault = life.cipher = life.backing = None
        life.backing_action = self.backing
        life.adapter = Mock()
        life.adapter.directory_processes.return_value = [101, 102]
        life.adapter.process.return_value = {'absent': True}
        life.adapter.mount_present.side_effect = lambda *_: self.table.exists()
        life.adapter.directory_state.side_effect = lambda *_: {'mounted': self.table.exists(), 'sessions': 0}
        life.session_remains = Mock(return_value=False)
        life.observe_mount = lambda: dict(mount_id=self.table.read_text(), mountpoint=str(life.point))
        life.storage_restored = lambda before, after: before == after
        self.enterContext(patch('lurker_lab.suites.directories.directory_preferences.capture_storage',
                                return_value=(None, {'valid': True})))

    def backing(self, action, *args, **kwargs):
        self.assertEqual(os.getpid(), self.pid)
        self.events.append(action)
        if action == 'prepare':
            return {'status': 'ready', 'directory': {'path': str(self.root), 'device': self.root.stat().st_dev}}
        if action == 'observe':
            return self.life.backing
        self.assertFalse(self.table.exists())
        return {'status': 'retired'}

    def close(self, *args):
        self.assertEqual(os.getpid(), self.pid)
        self.events.append('close')
        self.table.unlink()
        return {'exit': 0}

    def execute(self, fault):
        life = self.life

        def actions(case):
            life.case = case
            self.assertNotEqual(os.getpid(), self.pid)
            life.vault.mkdir(mode=0o700)
            case.request('directory-source')
            self.table.write_text('original')
            if fault == 'crash':
                os._exit(8)
            life.record_mount('native-mount', life.observe_mount())
            if fault in ('reopened', 'changed-session'):
                life.exercise_worker_loss()
                self.table.write_text('reopened')
                life.record_mount('append-mount', life.observe_mount())
                os._exit(8)
            if fault == 'replace':
                self.table.write_text('replacement')
            if fault == 'success':
                self.table.unlink()
            case.check('close-exit', 0, argv=['lurker', 'unmount', str(life.point)], exit_value=0)
            case.check('detached', life.directory_state())

        def prepare(case):
            grant_directories(case, 'home', 'tmp')
            life.actions = actions
            life.run()

        return self.case.run(lambda case: execute_child(case, prepare), report_script_errors=True)

    def test_reboot_underlay_does_not_select_child_dispatch(self):
        self.life.underlay = {'device': 17}
        self.life.record_mount('checkpoint-mount', {'mountpoint': str(self.life.point)})
        self.assertEqual(self.life.directory_state(), {'mounted': False, 'sessions': 0})
        self.life.adapter.directory_state.assert_called_once()

    def test_parent_releases_before_the_final_assertions(self):
        result = self.execute('success')
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(self.events, ['prepare', 'retire'])
        self.assertFalse(self.life.point.exists())
        session = read_json(self.case.work / 'resources.json')['sessions'][0]
        self.assertEqual((session['method'], session['status']), ('cryfs', 'released'))
        self.assertEqual((session['source'], session['mountpoint']), (str(self.life.vault), str(self.life.point)))
        self.assertEqual(session['mount_id'], 'original')

    def test_a_live_monitor_prevents_retiring_the_backing_after_detach(self):
        self.life.adapter.process.side_effect = lambda pid, _: {'absent': True} if pid == 101 else {'pid': 102}
        result = self.execute('success')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertTrue(result['steps'][-1]['observed']['processes_unresolved'])
        self.assertEqual(self.events, ['prepare'])
        self.assertFalse(self.case.resources.isolated)

    def test_missing_process_identity_cannot_authorize_release(self):
        self.life.adapter.directory_processes.side_effect = ValueError('no original session')
        result = self.execute('success')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertNotIn('retire', self.events)

    def test_crash_before_an_observation_rechecks_native_identity_and_closes_first(self):
        result = self.execute('crash')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events, ['prepare', 'close', 'retire'])
        self.assertEqual(read_json(self.case.work / 'resources.json')['phase'], 'closed')

    def test_crash_after_worker_loss_closes_the_reopened_mount(self):
        self.prepare('R03')
        life = self.life
        life.session_binding = lambda: {'name': 'original', 'worker': {'pid': 101}, 'monitor': {'pid': 102}}
        life.runtime_released = lambda binding: not self.table.exists()

        def interrupt(binding, mount):
            self.assertEqual(os.getpid(), self.pid)
            self.assertEqual(binding['name'], 'original')
            self.assertEqual(mount, life.observe_mount())
            self.events.append('interrupt')
            return 9

        def fault_close():
            self.table.unlink()
            log = self.root / 'fault.log'
            log.write_bytes(b'Backend exit result is unavailable')
            return dict(status='completed', exit=1, log=log, published_log='logs/fault.txt')

        life.interrupt_worker, life.bound_close = interrupt, fault_close
        result = self.execute('reopened')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events, ['prepare', 'interrupt', 'close', 'retire'])
        grant = read_json(self.case.work / 'resources.json')['directory']
        self.assertTrue(grant['interruption']['released'])
        self.assertEqual(grant['mount']['mount_id'], 'reopened')

    def test_missing_session_stops_the_case_before_the_fault(self):
        self.prepare('R03')
        self.life.session_binding = Mock(side_effect=ValueError('missing session'))
        self.life.interrupt_worker = Mock()
        result = self.execute('reopened')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.life.interrupt_worker.assert_not_called()
        self.assertEqual(self.events, ['prepare', 'close', 'retire'])
        self.assertIsNone(read_json(self.case.work / 'resources.json')['directory']['processes'])

    def test_changed_session_cannot_authorize_a_close_after_a_refused_interruption(self):
        self.prepare('R03')
        life = self.life
        original = {'name': 'original', 'worker': {'pid': 101}, 'monitor': {'pid': 102}}
        life.session_binding = Mock(side_effect=[original, dict(original, name='changed')])
        life.interrupt_worker = Mock(side_effect=ValueError('changed session'))
        life.bound_close = Mock()
        result = self.execute('changed-session')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'fault-target-exited')
        self.assertEqual(life.interrupt_worker.call_args.args[0], original)
        life.session_binding.assert_called_with(cleanup=True)
        life.bound_close.assert_not_called()
        self.assertTrue(self.table.exists())

    def test_zero_exit_with_a_busy_mount_fails_even_when_cleanup_succeeds(self):
        result = self.execute('busy')
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'clean'))
        self.assertEqual(result['steps'][-1]['observed'], {'mounted': True, 'sessions': 0})
        self.assertEqual(self.events, ['prepare', 'close', 'retire'])

    def test_a_replacement_is_never_closed_or_retired(self):
        result = self.execute('replace')
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
        self.assertEqual(self.events, ['prepare'])
        self.assertEqual(self.table.read_text(), 'replacement')

    def test_failed_preparation_runs_the_same_release(self):
        original = self.life.prepare_mountpoint

        def fail():
            original()
            raise OSError()

        self.life.prepare_mountpoint = fail
        result = self.execute(None)
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events, ['prepare', 'retire'])

    def retained_case(self):
        self.life.session_remains.return_value = True
        result = self.execute('busy')
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
        held = {self.case.prefix: self.case.retained[0]} if self.case.resources.isolated else {}
        state = dict(pending_cleanup=[self.case.prefix], retained=self.case.retained)
        gpg = dict(operation='gpg-recipients', phase='exercise', cleanup='private-files-removed')
        return state, held, gpg

    def test_inactive_cryfs_session_allows_private_gpg_but_blocks_storage(self):
        state, isolated, gpg = self.retained_case()
        self.assertTrue(isolated)
        self.assertIsNone(resource_conflict(gpg, state, isolated))
        storage = dict(operation='cli-storage', phase='exercise', cleanup='release-owned-storage')
        self.assertEqual(resource_conflict(storage, state, isolated)['capability'], 'protected-storage')
        state['retained'].append({'kind': 'unknown'})
        self.assertEqual(resource_conflict(gpg, state, isolated)['capability'], 'exclusive-native-resources')

    def test_unknown_process_stops_only_the_affected_host(self):
        self.life.adapter.process.side_effect = PermissionError()
        state, isolated, gpg = self.retained_case()
        self.assertFalse(isolated)
        self.assertEqual(resource_conflict(gpg, state, isolated)['capability'], 'exclusive-native-resources')
        self.assertIsNone(resource_conflict(gpg, dict(pending_cleanup=[], retained=[]), {}))

    def test_changed_session_cannot_be_isolated(self):
        self.life.adapter.directory_processes.side_effect = [[101, 102], [101, 103]]
        state, isolated, gpg = self.retained_case()
        self.assertFalse(isolated)
        self.assertIsNotNone(resource_conflict(gpg, state, isolated))
