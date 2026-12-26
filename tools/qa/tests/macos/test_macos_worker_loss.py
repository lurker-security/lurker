import hashlib
import json
import os
from pathlib import Path
import tempfile
import shutil
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.suites.macos import macos_worker_loss as loss
from lurker_lab.suites.storage.mounted_payload import payload_actions
from test_schema import plan


class MacWorkerLossControls(unittest.TestCase):
    def prepare(self, backend):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = loss.macos_worker_loss_recipe(backend)
        row = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[s['id'] for s in recipe['assertions']])
        frozen = plan() | {'hosts': ['macos'], 'plan': [row], 'schema': 3}
        case = Case(frozen, row, recipe, '1' * 64, work / 'results', work / 'work', '2' * 64)
        inputs = SimpleNamespace(environment={}, tools={'cc': '/usr/bin/cc'})
        identity = SimpleNamespace(uid=os.getuid(), sudo='/usr/bin/sudo')
        self.case, self.events = case, []
        with (patch('lurker_lab.suites.macos.macos_image_case.installed_candidate',
                    side_effect=lambda current, _: current.check('installed-artifact-match', True) and '/app/lurker'),
              patch('lurker_lab.suites.macos.macos_directory_storage.prepare_storage_case_inputs',
                    side_effect=lambda current, _: current.check('pinned-inputs-match', True))):
            self.life = life = loss.MacWorkerLoss(case, inputs, identity, {'installed': {}}, None, None)
        life.root = work / 'sessions'
        life.root.mkdir(mode=0o700)
        life.processes = Mock()
        life.processes.info.return_value = None
        life.processes.interrupt.side_effect = lambda token: self.events.append(('interrupt', token))
        life.check_owner = Mock()
        life.inventory = Mock(return_value={})
        life.prepare_image_prerequisites = Mock()
        life.image = Mock(source_identity=(1, 2))
        life.image.directory = work / 'private-backing'
        life.image.directory.mkdir(mode=0o700)
        life.image.attach.return_value = {'directory': mount_root_metadata(life.image.directory.stat())}
        life.image.observe.return_value = life.image.original
        self.volume = {'root': {'device': 11, 'inode': 143}}
        self.line = f'FSKit on {life.mountpoint} (fuse-t, local, fskit)'
        self.active = False
        life.mounts = Mock(side_effect=lambda *a, **k: self.line if self.active else '')
        life.observe = Mock(side_effect=lambda *a, **k: self.volume)
        life.terminal = self.terminal
        life.native = Mock(side_effect=self.cleanup_operation)
        case.operation, case.command = self.operation, self.command
        self.tokens = self.enterContext(patch.object(loss, 'worker_tokens', return_value=(b'monitor', b'child')))
        self.enterContext(patch.object(loss, 'case_sessions', return_value=[]))
        probe = Mock()
        probe.mount_present.side_effect = lambda _: self.active
        self.enterContext(patch('lurker_lab.suites.macos.macos_directory_storage.case_mount_probe', return_value=({}, probe)))
        self.enterContext(patch('lurker_lab.suites.macos.macos_directory_storage.installed_package_unchanged',
                                return_value={'bytes_match': True, 'admin_owned': True}))
        self.enterContext(patch.object(loss, 'verify_macos_storage_workload', self.payload))
        self.result = {'signal': 9, 'code': None, 'closed_ack': False}
        self.diagnostic = 'Backend did not confirm a clean close'
        self.changed_archive = False

    def record(self, name, value):
        path = self.directory / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    def terminal(self, label, action, args, secret, *, backend=None):
        self.events.append((label, backend))
        if action == 'create':
            self.life.source.mkdir(mode=0o700)
        else:
            self.active = True
            self.directory = self.life.root / 'session-13-24'
            self.directory.mkdir(mode=0o700)
            self.session = {'source': args[0], 'mountpoint': args[1], 'backend': self.life.backend,
                            'readonly': False, 'source_identity': loss.identity_of(mount_root_metadata(self.life.source.stat())),
                            'process': {'pid': 23, 'birth': '24:7'}, 'supervisor': {'pid': 42, 'birth': '22:2'},
                            'mount_identity': self.line, 'mounted_directory': self.volume['root']}
            if self.life.backend == 'cryptomator':
                self.session['fence'] = {'armed': True, 'identity': loss.identity_of(self.life.underlay),
                                         'owner': os.getuid(), 'original_mode': self.life.underlay['mode'] & 0o7777}
            self.record('backend-process.json', self.session['process'])
            self.record('session.json', self.session)
        self.case.check(label + '-terminal-protocol', True)
        self.case.check(label + '-exit', 0)

    def payload(self, lifecycle, phase, volume, *, compiled):
        for action in payload_actions(phase):
            self.case.check(phase + '-payload-' + action, True)
        self.events.append(('payload', phase))

    def operation(self, label, argv, *args, **kwargs):
        self.assertEqual(argv, [self.life.binary, 'unmount', '--method', self.life.backend, str(self.life.source)])
        self.events.append((label, None))
        self.active = False
        if self.changed_archive:
            self.directory.rename(self.directory.with_name('failed-' + self.directory.name))
        else:
            shutil.rmtree(self.directory)
        path = self.case.work / 'fault.log'
        status = f" signal Some({self.result['signal']})" if self.result else ""
        path.write_text(self.diagnostic + status)
        return {'status': 'completed', 'exit': 1, 'log': path, 'published_log': 'logs/fault.txt'}

    def cleanup_operation(self, label, *args, **kwargs):
        self.events.append((label, None))
        self.active = False

    def command(self, label, argv, *args):
        self.active = False
        self.directory.rename(self.directory.with_name(label))
        self.case.check(label, 0)

    def exercise(self):
        return self.case.run(lambda _: self.life.run())

    def prepare_busy(self, *, mounted=False, changed=False):
        self.prepare('cryfs')
        self.life.installed = {'files': {'Contents/MacOS/lurker': {'sha256': 'original'}}}

        def busy(label, argv, *args, **kwargs):
            self.active = mounted
            path = self.case.work / 'busy.log'
            path.write_text('Directory is busy or native unmount failed; session preserved.')
            if changed:
                self.session['supervisor']['pid'] += 1
                self.record('session.json', self.session)
            return dict(status='completed', exit=1, log=path, published_log='logs/busy.txt')

        def cleanup(label, argv, *args, **kwargs):
            self.assertEqual(self.case.status, 'FAIL')
            self.assertEqual(label, 'fault-session')
            return self.operation(label, argv)

        self.case.operation = busy
        self.case.cleanup_operation = Mock(side_effect=cleanup)
        self.enterContext(patch.object(loss, 'wait_until', side_effect=lambda predicate: predicate()))
        self.enterContext(patch('lurker_lab.suites.directories.directory_preferences.case_sessions',
                                side_effect=lambda *_: [self.session] if self.directory.exists() else []))
        self.enterContext(patch('lurker_lab.suites.macos.macos_guard.trusted_path', return_value='/app/lurker'))
        self.enterContext(patch('lurker_lab.common.records.sha256_file', return_value='original'))
        self.enterContext(patch('subprocess.check_output', return_value=''))

    def test_busy_close_fails_then_releases_the_verified_stopped_session(self):
        self.prepare_busy()
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'fault-session-removed')
        self.assertTrue(any(path.endswith('-fault-busy.json') for path in result['evidence']))
        self.case.cleanup_operation.assert_called_once()
        self.life.image.retire.assert_called_once()
        self.assertNotIn(('append', 'auto'), self.events)

    def test_busy_close_keeps_a_live_mount_or_changed_session(self):
        for change in (dict(mounted=True), dict(changed=True)):
            with self.subTest(**change):
                self.prepare_busy(**change)
                result = self.exercise()
                self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
                self.case.cleanup_operation.assert_not_called()
                self.life.image.retire.assert_not_called()

    def test_all_three_installed_workflows_recover_the_same_private_fixture(self):
        for backend in ('gocryptfs', 'cryfs', 'cryptomator'):
            with self.subTest(backend=backend):
                self.prepare(backend)
                result = self.exercise()
                self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
                self.assertEqual(self.events, [('create', None), ('write', backend), ('payload', 'write'),
                    ('interrupt', b'child'), ('fault-close-cli', None), ('append', 'auto'), ('payload', 'append'),
                    ('verify', 'auto'), ('payload', 'verify')])
                self.assertEqual(self.tokens.call_count, 2)
                self.assertFalse((self.life.root / 'failed-session-13-24').exists())

    def test_replaced_task_or_kernel_refusal_blocks_before_recovery(self):
        for refusal in ('changed', 'denied'):
            self.prepare('cryptomator')
            if refusal == 'changed':
                self.tokens.side_effect = [(b'monitor', b'child'), (b'monitor', b'other')]
            else:
                self.life.processes.interrupt.side_effect = PermissionError('denied')
            result = self.exercise()
            self.assertEqual((result['status'], result['cleanup']), ('BLOCKED', 'clean'))
            self.assertNotIn(('interrupt', b'child'), self.events)
            self.assertNotIn(('fault-close-cli', None), self.events)

    def test_replacement_archive_wrong_exit_or_diagnostic_cannot_authorize_reopen(self):
        for damage in ('archive', 'exit', 'message'):
            self.prepare('cryfs')
            if damage == 'archive':
                self.changed_archive = True
            elif damage == 'exit':
                self.result['signal'] = 15
            else:
                self.diagnostic = 'unrelated refusal'
            result = self.exercise()
            self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
            self.assertEqual(result['steps'][-1]['id'], 'fault-session-removed')
            self.assertNotIn(('append', 'auto'), self.events)
            self.life.image.retire.assert_not_called()

    def test_unavailable_terminal_result_requires_its_own_diagnostic(self):
        self.prepare('gocryptfs')
        self.result = None
        self.diagnostic = 'Backend exit result is unavailable'
        self.assertEqual(self.exercise()['status'], 'PASS')

    def test_missing_native_signal_api_blocks_before_the_private_image(self):
        self.prepare('cryptomator')
        self.life.owner = {'token': 'a' * 32, 'operation': 'test'}
        del self.life.prepare_image_prerequisites
        with patch.object(loss, 'DarwinProcesses', side_effect=AttributeError('unavailable')):
            self.assertEqual(self.exercise()['status'], 'BLOCKED')
        self.life.image.attach.assert_not_called()
