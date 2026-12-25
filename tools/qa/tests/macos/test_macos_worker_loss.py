from contextlib import contextmanager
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
from lurker_lab.suites.macos import macos_worker_loss as loss, macos_fence_campaign as fence
from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
from lurker_lab.suites.storage.mounted_payload import payload_actions
from test_schema import plan


class MacWorkerFixture(unittest.TestCase):
    def prepare(self, backend, *, recipe=None, lifecycle=loss.MacWorkerLoss):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        recipe = recipe or loss.macos_worker_loss_recipe(backend)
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
            self.life = life = lifecycle(case, inputs, identity, {'installed': {}}, None, None)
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


class MacWorkerLossControls(MacWorkerFixture):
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


class FenceCampaignControls(MacWorkerFixture):
    def prepare_campaign(self):
        with patch.object(fence, 'require_sqlite_runtime',
                          side_effect=lambda current, *_: current.check('sqlite-runtime-ready', True)):
            self.prepare('cryptomator', recipe=fence.fence_recipe(), lifecycle=fence.MacFenceCampaign)
        self.point = Path(self.life.mountpoint)
        self.life.rename = self.rename
        self.life.processes.token.return_value = b'monitor'
        self.life.processes.interrupt.side_effect = self.detach
        self.enterContext(patch.object(fence, 'fence_payload', self.records))
        self.enterContext(patch.object(fence, 'case_sessions', return_value=[]))
        self.writer = Mock()
        self.writer.poll.return_value = None
        self.refusal = b'Fence restoration refused'
        self.damage = None

    @contextmanager
    def records(self, lifecycle, phase):
        self.events.append(('records', phase))
        yield self.writer

    def rename(self, source_fd, source, target_fd, target, flags):
        self.assertEqual(source_fd, target_fd)
        self.assertEqual(flags, 4)
        if os.fsdecode(target) in os.listdir(target_fd):
            raise FileExistsError('occupied')
        os.rename(source, target, src_dir_fd=source_fd, dst_dir_fd=target_fd)
        return 0

    def detach(self, token):
        self.events.append(('interrupt', token))
        self.active = False
        self.point.chmod(0 if self.damage != 'plaintext' else 0o700)
        self.record('backend-result.json', self.result)
        if self.damage == 'occupied':
            self.point.with_name('original-underlay').mkdir()
        if self.damage == 'guardian':
            self.life.processes.token.return_value = b'replaced'

    def operation(self, label, argv, *args, **kwargs):
        self.assertFalse(self.active)
        if label == 'replacement-close-cli':
            self.assertEqual(argv, [self.life.binary, 'unmount', '--method', 'cryptomator', str(self.life.source)])
            self.events.append((label, None))
            self.assertNotEqual(self.point.lstat().st_ino, self.life.underlay['inode'])
            if self.damage == 'replacement':
                self.point.chmod(0o750)
            elif self.damage == 'original':
                self.point.with_name('original-underlay').chmod(0o750)
            self.record('fence-restore-request.json', {'nonce': '211'})
            self.record('fence-restore-result.json', {'nonce': '211', 'restored': self.damage == 'refusal-ack'})
            path = self.case.work / 'replacement.log'
            path.write_bytes(self.refusal)
            return {'status': 'completed', 'exit': 1, 'log': path, 'published_log': 'logs/replacement.txt'}
        self.assertEqual(self.point.lstat().st_ino, self.life.underlay['inode'])
        self.point.chmod(0o750 if self.damage != 'restored' else 0o700)
        return super().operation(label, argv, *args, **kwargs)

    def test_campaign_requires_the_separate_disposable_mac_selection(self):
        catalog, rows = campaign_catalog(['macos'], 'cryptomator-fence')
        self.assertEqual([row['id'] for row in rows], ['B05', 'B06', 'C07'])
        self.assertEqual(catalog['recipes'][rows[-1]['recipe_sha256']], fence.fence_recipe())
        for hosts in (['debian'], ['macos', 'debian']):
            with self.assertRaises(ValueError):
                campaign_catalog(hosts, 'cryptomator-fence')
        self.prepare_campaign()
        with self.assertRaisesRegex(ValueError, 'disposable Mac campaign'):
            loss.worker_loss_case(self.case, None, None, None, None, None)

    def test_full_fence_recovery_demands_both_inodes_and_live_committed_writer(self):
        self.prepare_campaign()
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(self.events, [('create', None), ('write', None), ('records', 'commit'),
                                       ('interrupt', b'child'), ('replacement-close-cli', None),
                                       ('fault-close-cli', None), ('reopen', None), ('records', 'recover')])
        self.assertEqual(self.writer.poll.call_count, 2)

    def test_no_writer_or_unbound_worker_prevents_interruption(self):
        for damage in ('writer', 'worker'):
            with self.subTest(damage=damage):
                self.prepare_campaign()
                if damage == 'writer':
                    self.writer.poll.return_value = 1
                else:
                    self.tokens.side_effect = ValueError('no proof')
                self.assertEqual(self.exercise()['status'], 'BLOCKED')
                self.life.processes.interrupt.assert_not_called()

    def test_an_occupied_destination_does_not_replace_an_empty_directory(self):
        self.prepare_campaign()
        self.damage = 'occupied'
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(self.point.lstat().st_ino, self.life.underlay['inode'])
        self.assertTrue(self.point.with_name('original-underlay').is_dir())
        self.assertNotIn(('replacement-close-cli', None), self.events)

    def test_unexpected_fault_or_changed_fence_never_authorizes_reopen(self):
        for damage in ('plaintext', 'replacement', 'original', 'restored', 'guardian', 'signal', 'diagnostic',
                       'refusal-ack'):
            with self.subTest(damage=damage):
                self.prepare_campaign()
                self.damage = damage
                if damage == 'signal':
                    self.result['signal'] = 15
                if damage == 'diagnostic':
                    self.refusal = b'unrelated refusal'
                result = self.exercise()
                self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
                self.assertNotIn(('records', 'recover'), self.events)
                self.life.image.retire.assert_not_called()


if __name__ == '__main__':
    unittest.main()
