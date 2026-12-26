"""Use real child exits and a private mount table. No native devices are used."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import atomic_json, json_bytes, load_json, read_json
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.storage_fixture_case import StorageFixture, verify_mounted_source
from lurker_lab.suites.storage.storage_smoke_cleanup import run_storage


class StorageExecutorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.table = self.root / 'mount'
        self.pid = os.getpid()
        self.events = []
        self.identity = SimpleNamespace(system='Linux', host_id='debian', uid=os.getuid(), sudo='inert')
        self.enterContext(patch('platform.system', return_value='Linux'))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke_cleanup.capture_storage',
                                return_value=(None, {'valid': True})))
        self.enterContext(patch('lurker_lab.suites.storage.storage_smoke_cleanup.restored', return_value=True))
        key = key_for('debian', 'S03')
        checks = [assertion('payload'), assertion('native-inventory-restored'), assertion('cleanup-complete')]
        recipe = dict(key=key, id='S03', operation='cli-storage', timeout_seconds=5, cleanup='release-owned-storage',
                      artifact_kind='installed', parameters={'frontend': 'cli'}, assertions=checks)
        row = dict(host='debian', key=key, assertions=[item['id'] for item in checks],
                   recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest())
        plan = dict(schema=3, round='control', deadline=utc_text(utc_now() + timedelta(seconds=30)))
        self.case = Case(plan, row, recipe, '1' * 64, self.root / 'facts', self.root / 'work', '2' * 64)
        self.case.operation = self.case.cleanup_operation = self.native
        fixture = self.fixture = StorageFixture()
        fixture.owner, fixture.case, fixture.environment = {}, self.case, {}
        fixture.sequence, fixture.uncertain = 0, False
        fixture.source_program = lambda: 'no native program'
        fixture.identity, fixture.python, fixture.scope = self.identity, 'inert', 'private'
        fixture.base, fixture.transaction = str(self.root), 'test'
        fixture.state = fixture.claim = None
        fixture.mount_guard = Mock()
        fixture.mount_guard.return_value.__enter__ = Mock(return_value=Mock(check=self.mounted))
        fixture.mount_guard.return_value.__exit__ = Mock(return_value=False)
        self.frontend = SimpleNamespace(binary_keyfile=False, cleanup_close=self.close,
                                        command_argv=lambda *args: list(args))
        self.claim = dict(scope='private', transaction='test', lock={}, source=None, profile=None,
                          image=str(self.root / 'test/source/image'), source_parent=str(self.root / 'test/source'),
                          mountpoint=str(self.root / 'test/mnt'))

    def mounted(self):
        return {'mount_id': self.table.read_text()}

    def native(self, label, *args, **kwargs):
        self.assertEqual(os.getpid(), self.pid)
        action = load_json(kwargs['control_input'])['action']
        self.events.append(action)
        state = dict(status='closed', next_phase=0)
        if action == 'prepare':
            state.update(status='prepared')
        elif action == 'bind-source':
            self.claim.update(source={'inode': 23}, profile={'backend': 'test'})
        elif action == 'observe-open-write':
            self.assertEqual(self.mounted(), {'mount_id': 'original'})
            state.update(status='open', current_chain={'mount': self.mounted()})
        elif action == 'observe-close-write':
            self.assertFalse(self.table.exists())
            state.update(next_phase=1)
        elif action == 'retire':
            self.assertFalse(self.table.exists())
            state.update(status='retired')
        else:
            self.fail(action)
        path = self.root / label
        atomic_json(path, dict(schema=1, claim=self.claim, state=state))
        return {'exit': 0, 'status': 'completed', 'log': str(path)}

    def close(self, phase):
        self.assertEqual(os.getpid(), self.pid)
        self.assertEqual(self.frontend.binding, (self.claim['image'], self.claim['mountpoint']))
        self.events.append('cleanup-close-' + phase)
        self.table.unlink()
        return dict(status='completed', exit=0, protocol_valid=True, retained=False)

    def command(self, name, *, exit_code=0):
        self.assertNotEqual(os.getpid(), self.pid)
        root = self.case.work / name
        root.mkdir(mode=0o700)
        argv = [name, self.claim['image'], self.claim['mountpoint']]
        atomic_json(root / 'intent.json', dict(managed=True, argv=argv, cwd=str(self.case.work)))
        atomic_json(root / 'result.json', dict(status='completed', exit=exit_code, retained=False,
                                                terminal_eof=True, protocol_valid=True))

    def execute(self, fault):
        def actions(child):
            fixture = self.fixture
            fixture.call('prepare')
            self.command('create')
            if fault == 'change-intent':
                path = child.work / 'create/intent.json'
                atomic_json(path, read_json(path) | {'argv': ['other']})
                os._exit(6)
            if fault == 'create':
                os._exit(7)
            fixture.call('bind-source')
            self.command('open-write')
            self.table.write_text('original')
            if fault == 'open':
                os._exit(8)
            fixture.call('observe-open-write')
            if fault == 'fsid':
                value = fixture.observe_mount_as_administrator(fixture.claim['mountpoint'])
                child.check('payload', value['fsid'] != 'original')
            if fault == 'replace':
                self.table.write_text('new')
            if fault == 'uncertain':
                fixture.uncertain = True
            child.check('payload', fault not in {'payload', 'replace', 'uncertain'})
            self.command('close-write', exit_code=int(fault == 'failed-close'))
            if fault == 'failed-close':
                os._exit(9)
            self.table.unlink()
            if fault == 'close':
                os._exit(10)
            fixture.call('observe-close-write')

        def prepare(case):
            run_storage(case, None, self.identity, {}, self.frontend, self.fixture, {'valid': True}, actions)

        return self.case.run(lambda case: execute_child(case, prepare), report_script_errors=True)

    def test_native_calls_run_in_the_parent(self):
        tracking = dict(state='tracked', name='case-volume', mapping='/mapping', owner='privileged')
        with patch('lurker_lab.suites.storage.storage_inventory.source_tracking',
                   side_effect=[{'state': 'absent'}, tracking]) as observed:
            result = self.execute(None)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(self.events, ['prepare', 'bind-source', 'observe-open-write', 'observe-close-write', 'retire'])
        record = read_json(self.case.work / 'resources.json')
        self.assertTrue(record['storage']['retired'])
        self.assertEqual(record['sessions'][0]['status'], 'released')
        self.assertEqual(record['sessions'][0]['source'], self.claim['image'])
        self.assertEqual(record['sessions'][0]['mountpoint'], self.claim['mountpoint'])
        self.assertEqual(record['sessions'][0]['mount_id'], 'original')
        self.assertEqual(record['sessions'][0]['tracking'], tracking)
        self.assertEqual([call.args[0] for call in observed.call_args_list], [self.claim['image']] * 2)

    def check_administrator_probe(self, system, *, changed=False):
        fixture = self.fixture
        fixture.identity = SimpleNamespace(system=system, sudo='inert')
        fixture.observation_prefix = ''
        fixture.mount_command = lambda path: (system.lower(), ['probe'], {'path': path})
        labels = []

        def operation(cleanup, label, *args, **kwargs):
            if label == 'mounted-source':
                self.assertTrue(cleanup)
                request = load_json(kwargs['control_input'])
                self.assertEqual(request['action'], 'observe-payload')
                self.assertEqual(request['expected_mount'], self.mounted())
                path = self.root / label
                atomic_json(path, {'mount': self.mounted()} if not changed else {'source': 'different'})
                return dict(status='completed', exit=0, log=str(path))
            if 'fsid' not in label:
                return self.native(label, *args, **kwargs)
            self.assertEqual(os.getpid(), self.pid)
            self.assertEqual(cleanup, self.case.status == 'FAIL')
            self.assertEqual(load_json(kwargs['control_input']), {'path': self.claim['mountpoint']})
            labels.append(label)
            path = self.root / label
            self.assertFalse(path.exists())
            atomic_json(path, {'fsid': self.table.read_text()})
            return dict(status='completed', exit=0, log=str(path))

        def probe():
            doc = fixture.observe_mount_as_administrator(fixture.claim['mountpoint'])
            return {'mount_id': doc['fsid']}

        self.case.operation = lambda *args, **kw: operation(False, *args, **kw)
        self.case.cleanup_operation = lambda *args, **kw: operation(True, *args, **kw)
        fixture.request_extra = lambda action: {'mount': probe()} if action == 'observe-open-write' else {}
        fixture.mount_guard.return_value.__enter__.return_value.check = probe
        result = self.execute('fsid')
        if changed:
            self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'retained'))
            self.assertTrue(self.table.exists())
            self.assertNotIn('cleanup-close-write', self.events)
            return
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'clean'))
        self.assertEqual(labels, [f'storage-{system.lower()}-fsid-{i}' for i in range(1, 4)])
        self.assertEqual(self.events[-3:], ['cleanup-close-write', 'observe-close-write', 'retire'])

    def test_dragonfly_mount_queries_share_one_executor_sequence(self):
        self.check_administrator_probe('DragonFly')

    def test_openbsd_mount_queries_share_one_executor_sequence(self):
        self.check_administrator_probe('OpenBSD')

    def test_same_mount_with_a_changed_device_chain_prevents_close(self):
        self.check_administrator_probe('OpenBSD', changed=True)

    def test_freebsd_rechecks_the_original_image_and_md_provider(self):
        fixture = self.fixture
        fixture.identity = SimpleNamespace(system='FreeBSD', sudo='inert')
        fixture.filesystem, fixture.keyfile_lifecycle = 'exfat', False
        fixture.claim = self.claim | {'source': {'inode': 231}}
        chain = {'mount': {'mount_id': 'original'}, 'md': {'unit': 'md7'}}
        fixture.state = {'current_chain': chain}
        log = self.root / 'observation'
        atomic_json(log, chain)
        self.case.cleanup_operation = Mock(return_value=dict(status='completed', exit=0, log=str(log)))
        verify_mounted_source(fixture)
        request = load_json(self.case.cleanup_operation.call_args.kwargs['control_input'])
        self.assertEqual((request['md'], request['expected_image']), ('md7', {'inode': 231}))
        atomic_json(log, chain | {'md': {'unit': 'md8'}})
        with self.assertRaises(ValueError):
            verify_mounted_source(fixture)

    def test_lost_create_reply_with_a_changed_intent_keeps_the_image(self):
        self.assertEqual(self.execute('change-intent')['cleanup'], 'retained')
        self.assertEqual(self.events, ['prepare'])

    def test_lost_create_reply_binds_before_retire(self):
        result = self.execute('create')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events, ['prepare', 'bind-source', 'retire'])

    def test_lost_open_reply_requires_the_native_chain_before_close(self):
        result = self.execute('open')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events[-4:], ['observe-open-write', 'cleanup-close-write', 'observe-close-write', 'retire'])

    def test_lost_close_reply_is_observed_once(self):
        result = self.execute('close')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(self.events[-3:], ['observe-open-write', 'observe-close-write', 'retire'])

    def test_payload_failure_survives_successful_cleanup(self):
        result = self.execute('payload')
        self.assertEqual((result['reason'], result['cleanup']), ('assertion', 'clean'))
        self.assertEqual(self.events[-3:], ['cleanup-close-write', 'observe-close-write', 'retire'])

    def test_changed_mount_is_never_closed(self):
        self.assertEqual(self.execute('replace')['cleanup'], 'retained')
        self.assertEqual(self.table.read_text(), 'new')
        self.assertEqual(self.events[-1], 'observe-open-write')

    def test_failed_close_is_never_replayed(self):
        self.assertEqual(self.execute('failed-close')['cleanup'], 'retained')
        self.assertEqual(self.events[-1], 'observe-open-write')

    def test_child_can_report_uncertainty_but_cannot_clear_it(self):
        self.assertEqual(self.execute('uncertain')['cleanup'], 'retained')
        self.assertTrue(self.fixture.uncertain)
        self.assertEqual(self.events[-1], 'observe-open-write')
