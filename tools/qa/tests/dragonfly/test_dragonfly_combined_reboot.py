"""Exercise one Y07 checkpoint and its ordered three-engine readback."""

from copy import deepcopy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.directories.directory_payload import directory_payload, directory_payload_actions
from lurker_lab.suites.dragonfly.dragonfly_combined_reboot import (
    CombinedReboot, dragonfly_combined_reboot_case, dragonfly_combined_reboot_recipe,
)
from lurker_lab.suites.dragonfly.dragonfly_directory_reboot import DragonFlyDirectoryReboot
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES
from lurker_lab.suites.storage.payload_spec import payload_expectations


MODULE = 'lurker_lab.suites.dragonfly.dragonfly_combined_reboot.'


class CombinedRebootTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        recipe = dragonfly_combined_reboot_recipe()
        self.case = Mock(recipe=recipe, planned={'key': recipe['key']}, work=self.root, cleanup='not-needed', retained=[])
        self.context = dict(inputs=Mock(), identity=SimpleNamespace(host_id='dragonflybsd', system='DragonFly',
                            uid=os.getuid(), boot='old', sudo='sudo', release='native'), state={}, lock={}, archive={}, allow_reboot=True,
                            assigned_devices=[dict(kind='guest-disk', transport='ata', partition_uuid='partition')])
        self.enterContext(patch('platform.system', return_value='DragonFly'))

    def test_disabled_reboot_or_invalid_assignment_cannot_start_fixture(self):
        self.case.block.side_effect = ValueError('blocked')
        self.case.operation.return_value = dict(exit=0, status='completed')
        with patch(MODULE + 'CombinedReboot') as fixture:
            for change, reason in (({'allow_reboot': False}, 'setup'), ({'assigned_devices': [{}]}, 'device'),
                                   ({'assigned_devices': self.context['assigned_devices'] * 2}, 'device')):
                with self.assertRaisesRegex(ValueError, 'blocked'):
                    dragonfly_combined_reboot_case(self.case, self.context | change)
                self.assertEqual(self.case.block.call_args.args[0], reason)
            fixture.assert_not_called()

    def test_unassigned_guest_uses_one_private_disk_for_all_engines(self):
        self.context['assigned_devices'] = []
        self.exercise_shared_fixture(None)

    def test_assigned_guest_keeps_its_original_disk_on_resume(self):
        self.exercise_shared_fixture(self.context['assigned_devices'][0])

    def exercise_shared_fixture(self, expected_disk):
        case = self.case
        self.assertIs(case.recipe['parameters']['native_virtual_disk'], True)
        expected = list(case.recipe['assertions'])
        labels = set()
        mounted = set()
        initial = {}
        partition = {node: {'device': 1, 'inode': 2, 'rdev': 3} for node in ('disk_node', 'node')}
        backing = {'boot': 'old', 'status': 'ready', 'engines': {},
                   'backing': {'partition': partition, 'root': {'device': self.root.stat().st_dev}}}
        for name in DIRECTORY_ENGINES:
            parent = self.root / name
            parent.mkdir()
            plain = self.root / ('plain-' + name)
            plain.mkdir()
            backing['engines'][name] = {key: {'path': str(path), **mount_root_metadata(path.lstat())}
                                        for key, path in [('directory', parent), ('payload', plain)]}

        def check(label, observed, **kwargs):
            step = expected.pop(0)
            self.assertEqual((label, observed), (step['id'], step['expected']))

        def evidence(label, value):
            self.assertNotIn(label, labels)
            labels.add(label)

        def begin(current, context):
            resumed = 'reboot_result' in context
            if resumed:
                check('normal-reboot-confirmed', True)
            return resumed

        def initialize(fixture, case, inputs, identity, state, owner, *, assignment, after_reboot):
            self.assertEqual(assignment, expected_disk)
            fixture.case, fixture.identity, fixture.environment, fixture.inputs = case, identity, {}, inputs
            fixture.transaction, fixture.owner, fixture.compiled = 'a' * 32, owner, {}
            fixture.backend, fixture.after_reboot = 'none', after_reboot
            fixture.cli, fixture.sudo = 'lurker', 'sudo'
            check(('reboot-' if after_reboot else '') + 'installed-artifact-match', True)

        def paths(token):
            name = token.split('-')[1]
            return self.root / name / 'vault', self.root / ('plain-' + name) / 'mount'

        def terminal(label, argv, work, env, inputs, prompts, credentials, **kwargs):
            name = label.split('-')[0]
            if label.endswith('-create'):
                Path(argv[-1]).mkdir()
                initial[name] = credentials[0]
            else:
                self.assertEqual(credentials[0], initial[name])
                mounted.add(name)
            return dict(status='completed', protocol_valid=True, argv=argv, exit=0, duration_ms=1, published_log='log')

        def close(label, *args):
            mounted.remove(label.split('-')[0])
            check(label, 0)

        def payload(engine, phase, mount):
            self.assertIn(engine.backend, mounted)
            self.assertEqual(engine.payload_request(phase, mount)['transaction'], 'a' * 32 + '-' + engine.backend)
            for key in directory_payload_actions(phase):
                engine.case.check(phase + '-payload-' + key, True)

        def access(engine, mount):
            for label in ('directory-owner-access', 'directory-unrelated-access-denied', 'directory-feature-observations-recorded'):
                engine.case.check(label, True)

        def cleanup(fixture, before):
            self.assertFalse(mounted)
            case.cleanup = 'clean'
            return True, True

        case.private_terminal_operation.side_effect = terminal
        case.operation.return_value = {'status': 'completed', 'exit': 0}
        case.add_evidence.side_effect = evidence
        case.check.side_effect = check
        case.command.side_effect = close
        probe = Mock()
        probe.mount_present.return_value = False
        for key, value in {
                'begin_storage_reboot_case': begin, 'dragonfly_preferences_paths': paths,
                'NativeMountProbe': Mock(return_value=probe), 'dragonfly_preferences_observer': Mock(),
                'capture_storage': Mock(return_value=(None, {'valid': True})),
                'prepare_storage_case_inputs': lambda *args: check('pinned-inputs-match', True),
                'installed_package_unchanged': lambda state: {'bytes_match': True, 'admin_owned': True},
                'bsd_directory_access_and_features': access}.items():
            self.enterContext(patch(MODULE + key, value))
        self.enterContext(patch('lurker_lab.suites.directories.directory_lifecycle.execute_directory_payload', payload))
        self.enterContext(patch.object(CombinedReboot, '__init__', initialize))
        self.enterContext(patch.object(CombinedReboot, 'finish_cleanup', cleanup))
        self.enterContext(patch.object(CombinedReboot, 'session_remains', return_value=False))
        self.enterContext(patch.object(CombinedReboot, 'observe_mount', lambda engine: {'mountpoint': str(engine.point)}))
        action = self.enterContext(patch.object(DragonFlyDirectoryReboot, 'backing_action', side_effect=lambda *args, **kw: deepcopy(backing)))
        with self.assertRaises(RebootCasePending) as pending:
            dragonfly_combined_reboot_case(case, self.context)
        self.assertEqual(mounted, set(DIRECTORY_ENGINES))
        self.assertEqual(case.cleanup, 'unknown')
        checkpoint = pending.exception.request
        self.assertEqual(len(checkpoint['files']), 5)
        for secret in initial.values():
            self.assertNotIn(secret.decode(), str(checkpoint))
        mounted.clear()
        self.context['identity'].boot = backing['boot'] = 'new'
        dragonfly_combined_reboot_case(case, self.context | {'reboot_result': {}, 'reboot_checkpoint': checkpoint})
        self.assertFalse(expected)
        self.assertFalse(list(self.root.glob('reboot-credential-*')))
        actions = [call.args[0] for call in action.call_args_list]
        self.assertEqual((actions.count('prepare'), actions.count('reopen')), (1, 1))

    def test_replaced_append_mount_stops_before_the_shared_reboot(self):
        fixture = object.__new__(CombinedReboot)
        fixture.case, fixture.identity, fixture.prepare_backing = self.case, self.context['identity'], Mock()
        fixture.backing = {'boot': 'old', 'engines': {name: {} for name in DIRECTORY_ENGINES}}
        fixture.backing_action = Mock(return_value=fixture.backing)
        fixture.engines = []
        for name in DIRECTORY_ENGINES:
            engine = object.__new__(CombinedReboot)
            engine.backend, engine.underlay, engine.underlay_fsid, engine.cipher = name, {}, 1, {}
            engine.observe_mount = Mock(return_value={'mount_id': 'other'})
            fixture.engines.append(engine)

        def exercise(engine, *args, mount_observations=None, **kwargs):
            if mount_observations:
                mount_observations('append', {'mount_id': 'original'})

        self.case.check.side_effect = ValueError('failed')
        with patch(MODULE + 'exercise_directory_lifecycle', exercise), self.assertRaisesRegex(ValueError, 'failed'):
            fixture.start()
        self.case.check.assert_called_once_with('open-fixture-ready-for-reboot', False)
        for engine in fixture.engines:
            engine.point = self.root / engine.backend
            engine.probe = Mock()
            engine.probe.mount_present.return_value = True
        self.assertEqual(fixture.cleanup({}), (False, False))
        self.case.cleanup_operation.assert_not_called()

    def test_old_session_refuses_reopen_and_retains_the_shared_partition(self):
        fixture = object.__new__(CombinedReboot)
        fixture.case, fixture.backing_action = self.case, Mock()
        fixture.identity, fixture.transaction = self.context['identity'], 'a' * 32
        engine = Mock(backend='cryfs')
        engine.probe.mount_present.return_value = False
        engine.session_remains.return_value = True
        fixture.engines = [engine]
        self.case.check.side_effect = ValueError('failed')
        with self.assertRaisesRegex(ValueError, 'failed'):
            fixture.resume({'engines': {'cryfs': {}}, 'files': payload_expectations('verify')}, {'valid': True})
        self.case.check.assert_called_once_with('original-reboot-resources-released', False)
        self.assertEqual(fixture.finish_cleanup({}), (False, False))
        self.assertEqual(self.case.cleanup, 'retained')
        fixture.backing_action.assert_not_called()

    def test_each_engine_has_a_distinct_payload_journal(self):
        prefix = 'lurker_lab.suites.directories.directory_payload.'
        request = dict(schema=1, phase='write', mount={}, work=str(self.root), compiled={}, lock={})
        with (patch(prefix + 'directory_workload_guard'), patch(prefix + 'load_payload_inputs'),
              patch(prefix + 'run_payload_phase') as phase):
            for engine in DIRECTORY_ENGINES:
                directory_payload(request | {'transaction': 'a' * 32 + '-' + engine})
            self.assertEqual(len({call.args[-1] for call in phase.call_args_list}), 3)
            with self.assertRaisesRegex(ValueError, 'combined reboot'):
                directory_payload(request | {'transaction': 'a' * 32 + '-../invalid'})
