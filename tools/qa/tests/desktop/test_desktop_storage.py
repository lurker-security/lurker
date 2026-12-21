"""S06 script receipt controls; native installed acceptance is separate."""

from contextlib import ExitStack
from copy import deepcopy
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

from lurker_lab.common.records import atomic_json, json_bytes, sha256_file
from lurker_lab.suites.cases import Case, CaseBlocked, CaseFailed
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.desktop.desktop_storage import desktop_storage
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions
from test_schema import plan


class DesktopStorageControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'source'
        (self.source / 'lurker').mkdir(parents=True)
        (self.source / 'lurker/Cargo.toml').write_text('[workspace.dependencies]\nslint={default-features=false,features=["renderer-software"]}\n')
        archive = self.root / 'tools.zip'
        archive.write_bytes(b'script unit control')
        self.inputs = SimpleNamespace(source=self.source, environment={'PATH': '/usr/bin:/bin'},
            tools={'cc': '/usr/bin/cc'}, tools_archive=archive, tools_sha256=sha256_file(archive))
        self.identity = SimpleNamespace(host_id='debian', system='Linux', uid=os.getuid())
        self.owner = {'uid': os.getuid()}
        self.state = {'installed': {'files': {'usr/lib/lurker/bin/lurker-helper': {'executable': True, 'sha256': '1'*64}}},
                      'package_transaction': {'lock': self.owner}}
        self.inventory = {'valid': True, 'devices': [], 'mounts': []}

    def execute(self, fault=None, *, handoff=False):
        recipe = (desktop_handoff_recipe if handoff else desktop_storage_recipe)('debian')
        row = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(), assertions=[a['id'] for a in recipe['assertions']])
        frozen = plan()
        frozen.update(hosts=['debian'], plan=[row], deadline=utc_text(utc_now() + timedelta(minutes=5)))
        directory = self.root / uuid.uuid4().hex
        case = Case(frozen, row, recipe, '1'*64, directory / 'results', directory / 'work')
        source = case.work / 'owned-source'
        source.mkdir()
        claim = {'source': None, 'image': str(source / 'image'), 'source_parent': str(source), 'source_parent_identity': {}, 'mountpoint': '/fixed/mnt',
                 'mountpoint_identity': {}}
        original = {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o100600, 'links': 1, 'bytes': 536870912}
        mount = {'root': {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}, 'readonly': False}
        fixture = SimpleNamespace(claim=claim, state=None, sequence=0, uncertain=False, transaction='a'*32)
        def native(action, **kwargs):
            fixture.sequence += 1
            if action == 'prepare':
                fixture.state = {'status': 'prepared', 'next_phase': 0}
            elif action == 'bind-source':
                claim.update(source=original, profile={'fixed': True})
                fixture.state = {'status': 'closed', 'next_phase': 0}
            elif action.startswith('observe-open-'):
                fixture.state.update(status='open', current_chain={'mount': mount})
            elif action.startswith('observe-close-'):
                if fault == 'close-input' and (not handoff or action == 'observe-close-append'):
                    raise ValueError('native close did not occur')
                fixture.state.update(status='closed', next_phase=fixture.state['next_phase'] + 1,
                                     release={'kernel_loops': 0, 'process_references': 0})
            elif action == 'retire':
                fixture.state['status'] = 'retired'
            elif action != 'verify-closed':
                raise AssertionError('unknown fixture action')
            return {'claim': deepcopy(claim), 'state': deepcopy(fixture.state)}
        fixture.call = Mock(side_effect=native)
        guard = Mock()
        guard.__enter__ = Mock(return_value=SimpleNamespace(check=lambda: mount))
        guard.__exit__ = Mock(return_value=False)
        fixture.mount_guard = Mock(return_value=guard)
        flow = SimpleNamespace(failed=False, release_secret=Mock())
        def action(name, phase=None):
            if fault == 'create-input' and name == 'create':
                flow.failed = True
                raise ValueError('private text must never appear in evidence')
            if fault == 'close-input' and name == 'close':
                flow.failed = True
                raise ValueError('private text must never appear in evidence')
            return {'input_completed': True}
        flow.create = Mock(side_effect=lambda: action('create'))
        flow.open = Mock(side_effect=lambda phase: action('open', phase))
        flow.close = Mock(side_effect=lambda phase: action('close', phase))
        client = SimpleNamespace(start=Mock(), control=Mock(), begin=Mock(), wait=Mock(), finish=Mock(return_value={'fixed': True}))
        if fault == 'helper-proof':
            client.finish.side_effect = ValueError('unproven')
        descriptor = {'path': sys.executable, 'sha256': sha256_file(sys.executable)}
        def admitted(current, state, *, cli=None):
            current.artifact_sha256 = '3'*64
            if cli is None:
                current.check('installed-artifact-match', True)
            current.check('installed-desktop-admitted', True)
            return descriptor
        self.cli = SimpleNamespace(binding=None, source_binding=None, last_dispatched=None, cleanup_close=Mock())
        def cli_command(action, image, point, secret=None, *, source=None):
            for assertion in storage_command_assertions('cli', action):
                case.check(assertion['id'], assertion['expected'])
            self.cli.binding = (image, point)
            if source is not None:
                self.cli.source_binding = json_bytes(source)
            self.cli.last_dispatched = action
            return {'exit': 0}
        self.cli.command = Mock(side_effect=cli_command)
        def setup_cli(current, *args, **kwargs):
            current.artifact_sha256 = '3'*64
            current.check('installed-artifact-match', True)
            return self.cli
        def pinned(current, archive):
            current.check('pinned-inputs-match', True)
            return self.root
        def inventory(current, inputs, identity, environment, label, **kwargs):
            value = self.inventory if label == 'storage-before' or fault != 'inventory' else self.inventory | {'devices': ['new']}
            current.add_evidence(label, value)
            return None, value
        def volumes(current, environment, system, helper, label, **kwargs):
            return fault != label
        def payload(current, inputs, fixture, payloads, phase):
            actions = NAMESPACE_ACTIONS if phase == 'namespace' else payload_actions(phase)
            prefix = 'namespace-' if phase == 'namespace' else 'payload-' + phase + '-'
            for name in actions:
                current.check(prefix + name, fault != 'payload')
            current.check(prefix + 'source-chain-stable', True)
        display_result = {'status': 'passed', 'cleanup': 'clean', 'retained': [],
                          'observations': {'normal_close_sent': True, 'desktop_exit': 0}}
        def display(request, *, workflow):
            if fault == 'display-missing':
                return {'status': 'blocked', 'cleanup': 'clean', 'retained': [], 'processes': [{'role': 'server'}],
                        'reason': 'private-x11-startup', 'observations': {}}
            if fault == 'display-ready':
                return {'status': 'failed', 'cleanup': 'clean', 'retained': [], 'processes': [{'role': 'server'}],
                        'observations': {'display_clean': True}}
            try:
                workflow(SimpleNamespace(application=None))
            except ValueError:
                display_result['status'] = 'failed'
            finally:
                atomic_json(Path(request['root']) / 'result.json', display_result)
            return display_result
        def hashed(path):
            return '1'*64 if str(path) == '/usr/lib/lurker/bin/lurker-helper' else sha256_file(path)
        target = 'lurker_lab.suites.desktop.desktop_storage.'
        with ExitStack() as stack:
            values = {'platform.system': lambda: 'Linux', 'installed_desktop': admitted,
                'desktop_prerequisites': lambda env: {'Xvfb': descriptor, 'xauth': descriptor},
                'shutil.which': lambda *args, **kwargs: sys.executable, 'sha256_file': hashed,
                'prepare_storage_case_inputs': pinned, 'prepare_linux_inventory': lambda *args: None,
                'capture_storage': inventory, 'desktop_volume_matches': volumes, 'LinuxStorageFixture': lambda *args: fixture,
                'storage_leaf_matches': lambda *args: True, 'storage_default_backend_matches': lambda *args, **kwargs: True,
                'storage_open_chain_matches': lambda *args: fault != 'source-chain',
                'compile_x11_probe': lambda *args: descriptor, 'DesktopExecClient': lambda *args: client,
                'DesktopAppendExecClient': lambda *args: client, 'CliStorageFrontend': setup_cli,
                'storage_original_command_terminal': lambda result: result['exit'] == 0,
                'X11DesktopStorageInput': lambda *args, **kwargs: flow, 'run_desktop': display, 'storage_payload_case': payload,
                'helper_processes_closed': lambda *args: fault != 'live-helper',
                'installed_package_unchanged': lambda *args: {'bytes_match': True, 'admin_owned': True},
                'private_home_state': Mock(side_effect=[{}, {'new': True}, {'new': True}]) if fault == 'home' else lambda *args: {}}
            for name, value in values.items():
                stack.enter_context(patch(target + name, side_effect=value))
            stack.enter_context(patch('lurker_lab.suites.desktop.desktop_storage_cleanup.capture_storage', side_effect=inventory))
            if fault == 'compile':
                stack.enter_context(patch(target + 'compile_x11_probe', side_effect=ValueError('unavailable')))
            result = case.run(lambda current: desktop_storage(current, self.inputs, self.identity, self.state,
                                                               self.inputs.tools_archive, self.owner))
        return result, case, fixture, flow, client

    def test_every_ordered_assertion_and_three_payload_cycles_are_required(self):
        result, case, fixture, flow, client = self.execute()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(len(result['steps']), len(case.recipe['assertions']))
        self.assertEqual([v.args[0] for v in flow.open.call_args_list], ['write', 'append', 'verify'])
        self.assertEqual([v.args[0] for v in flow.close.call_args_list], ['write', 'append', 'verify'])
        flow.release_secret.assert_called_once()
        client.wait.assert_called_once()

    def test_dragonfly_blocks_before_any_vault_operation_when_setid_trace_is_unavailable(self):
        target = 'lurker_lab.suites.desktop.desktop_storage.'
        identity = SimpleNamespace(host_id='dragonflybsd', system='DragonFly', uid=os.getuid())
        policy = {'capability': 'native-setid-exec-trace', 'observed': None}
        for recipe_factory in (desktop_storage_recipe, desktop_handoff_recipe):
            recipe = recipe_factory(identity.host_id)
            case = Mock(recipe=recipe, planned={'key': recipe['key']})
            case.block.side_effect = CaseBlocked('setup')
            with (patch(target + 'platform.system', return_value=identity.system),
                  patch(target + 'os.geteuid', return_value=1000),
                  patch(target + 'dragonfly_setid_trace_policy', return_value=policy),
                  patch(target + 'private_environment') as environment):
                with self.assertRaises(CaseBlocked):
                    desktop_storage(case, self.inputs, identity, self.state, self.inputs.tools_archive, self.owner)
            case.block.assert_called_once_with('setup', policy)
            environment.assert_not_called()

    def test_cli_writes_and_verifies_while_only_the_desktop_appends(self):
        result, case, fixture, flow, client = self.execute(handoff=True)
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(len(result['steps']), len(case.recipe['assertions']))
        self.assertEqual([call.args[0] for call in self.cli.command.call_args_list],
                         ['create', 'open-write', 'close-write', 'open-verify', 'close-verify'])
        flow.create.assert_not_called()
        flow.open.assert_called_once_with('append')
        flow.close.assert_called_once_with('append')
        client.finish.assert_called_once()

    def test_failed_desktop_close_cannot_be_replaced_by_a_cli_close(self):
        result, case, _, flow, _ = self.execute('close-input', handoff=True)
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']),
                         ('FAIL', 'close-append-input-completed', 'retained'))
        self.assertEqual([call.args[0] for call in self.cli.command.call_args_list], ['create', 'open-write', 'close-write'])
        self.cli.cleanup_close.assert_not_called()
        flow.close.assert_called_once_with('append')
        self.assertTrue(case.retained)

    def test_unavailable_display_blocks_only_after_retiring_untouched_or_closed_fixture(self):
        for handoff in (False, True):
            result, case, fixture, flow, client = self.execute('display-missing', handoff=handoff)
            self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'display', 'clean'))
            client.start.assert_not_called()
            flow.open.assert_not_called()
            self.assertEqual(fixture.call.call_args_list[-1].args, ('retire',))

    def test_failed_display_startup_retires_the_already_closed_cli_fixture(self):
        result, case, fixture, flow, client = self.execute('display-ready', handoff=True)
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']),
                         ('FAIL', 'open-append-input-completed', 'clean'))
        self.assertFalse(case.retained)
        client.start.assert_not_called()
        flow.open.assert_not_called()
        self.assertEqual(fixture.call.call_args_list[-1].args, ('retire',))

    def test_failed_create_fails_current_assertion_without_replay_or_private_output(self):
        result, case, fixture, flow, client = self.execute('create-input')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'create-input-completed', 'clean'))
        flow.create.assert_called_once()
        flow.open.assert_not_called()
        flow.close.assert_not_called()
        self.assertNotIn(b'private text', b''.join((case.result_root / name).read_bytes() for name in case.evidence))

    def test_payload_failure_keeps_first_failure_and_uses_one_original_gui_close(self):
        result, case, fixture, flow, client = self.execute('payload')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']),
                         ('FAIL', 'payload-write-' + payload_actions('write')[0], 'clean'))
        flow.close.assert_called_once_with('write')
        flow.open.assert_called_once_with('write')
        self.assertEqual(fixture.call.call_args_list[-1].args, ('retire',))

    def test_failed_close_is_never_replayed_and_open_resources_are_retained(self):
        result, case, fixture, flow, client = self.execute('close-input')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'close-write-input-completed', 'retained'))
        flow.close.assert_called_once_with('write')
        self.assertNotIn('retire', [v.args[0] for v in fixture.call.call_args_list])
        self.assertTrue(case.retained)

    def test_native_source_or_helper_proof_failure_cannot_pass(self):
        for fault, identifier in [('source-chain', 'open-write-source-chain-match'), ('helper-proof', 'helper-executions-proven')]:
            result, *_ = self.execute(fault)
            self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', identifier))

    def test_conflicting_initial_volume_blocks_before_fixture(self):
        result, _, fixture, flow, _ = self.execute('initial')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        fixture.call.assert_not_called()
        flow.create.assert_not_called()

    def test_changed_source_or_volume_list_prevents_lock_even_during_cleanup(self):
        for fault in ('source-chain', 'write-open', 'write-before-lock'):
            result, _, _, flow, _ = self.execute(fault)
            self.assertEqual(result['status'], 'FAIL')
            flow.close.assert_not_called()

    def test_stale_mapping_after_lock_fails_before_reopen(self):
        result, _, _, flow, _ = self.execute('write-closed')
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'close-write-volume-list-refreshed'))
        flow.open.assert_called_once_with('write')
        flow.close.assert_called_once_with('write')

    def test_live_helper_or_changed_home_preserves_resource_ownership(self):
        for fault, identifier in [('live-helper', 'helper-processes-closed'), ('home', 'private-home-unchanged')]:
            result, case, *_ = self.execute(fault)
            self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', identifier, 'retained'))
            self.assertTrue(case.retained)

    def test_compile_failure_retires_the_empty_fixture_without_starting_the_display(self):
        result, case, fixture, flow, client = self.execute('compile')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'display-observer-compiled', 'clean'))
        client.start.assert_not_called()
        self.assertEqual([v.args[0] for v in fixture.call.call_args_list], ['prepare', 'retire'])

    def test_changed_inventory_cannot_pass_after_retirement(self):
        result, case, *_ = self.execute('inventory')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['cleanup']), ('FAIL', 'native-inventory-restored', 'retained'))
