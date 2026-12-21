"""Inert script controls. Only an installed native run qualifies the desktop."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.macos import macos_desktop_storage as mac
from lurker_lab.suites.cases import Case
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions
from test_schema import plan


class MacDesktopStorageTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.archive = self.root / 'suite'
        self.archive.write_bytes(b'inert')
        self.inputs = SimpleNamespace(environment={}, source=self.root, tools_archive=self.archive,
                                      tools_sha256=sha256_file(self.archive))
        self.owner = {'uid': os.getuid(), 'host_id': 'macos', 'machine': 'test-host', 'boot': 'boot'}
        self.identity = SimpleNamespace(**self.owner, system='Darwin')
        self.helper = self.root / 'lurker-helper'
        self.helper.write_bytes(b'helper')
        self.state = {'verified_installation_lock': self.owner, 'installed': {'files': {
            'Contents/MacOS/lurker-helper': {'mode': 0o755, 'sha256': sha256_file(self.helper)}}}}
        self.enterContext(patch.object(mac.platform, 'system', return_value='Darwin'))

        def admitted(case, state, *, cli):
            if cli is None:
                case.check('installed-artifact-match', True)
            case.artifact_sha256 = 'a' * 64
            case.check('installed-desktop-admitted', True)
            return {'binary': str(self.root / 'lurker-desktop'), 'sha256': 'd' * 64}

        self.enterContext(patch.object(mac, 'installed_desktop', side_effect=admitted))
        self.enterContext(patch.object(mac, 'trusted_path', side_effect=Path))
        self.enterContext(patch.object(mac, 'installed_package_unchanged', return_value={'admin_owned': True, 'bytes_match': True}))
        self.enterContext(patch('lurker_lab.suites.macos.macos_storage_smoke.prepare_storage_case_inputs',
                                side_effect=lambda case, archive: case.check('pinned-inputs-match', True)))
        self.server = self.enterContext(patch.object(mac, 'MacWindowServer')).return_value
        self.server.readiness.return_value = None
        self.rows = self.enterContext(patch.object(mac.MacDesktopStorage, 'row_matches', return_value=True))
        self.observer = self.enterContext(patch.object(mac, 'MacHelperObserver')).return_value.__enter__.return_value
        self.observer.terminal.wait.return_value = self.observer.terminal.is_set.return_value = False
        self.observer.process.poll.return_value = None
        self.observer.mark.side_effect = iter(range(1, 50))
        self.observer.finish.side_effect = lambda pid, phases, refresh: {
            'phases': [{'name': name, 'executions': 1} for name, _, _ in phases], 'helper_processes_exited': len(phases)}
        self.input = self.enterContext(patch.object(mac, 'MacWindowInput')).return_value
        self.ui = self.enterContext(patch.object(mac, 'MacStorageControls')).return_value
        self.desktop = self.enterContext(patch.object(mac, 'run_desktop', side_effect=self.desktop_run))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'inventory', return_value={'valid': True}))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'source_unchanged', return_value=True))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'observe', return_value={'uuid': 'original'}))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'bind_created_image', side_effect=self.bind))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'observe_open', autospec=True, side_effect=self.open))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'payload', side_effect=self.payload))
        self.enterContext(patch.object(mac.MacStorageLifecycle, 'admit_frontend', side_effect=self.admit_cli))
        self.enterContext(patch.object(mac, 'storage_original_command_terminal', return_value=True))
        self.cli = Mock()
        self.cli.command.side_effect = self.command
        self.fail_payload = False
        self.payloads = []

    def desktop_run(self, request, root, server, *, workflow, environment):
        window = {'pid': 51, 'window': 4, 'width': 1160, 'height': 848}
        self.assertTrue('HOME' in environment)
        clicks = 8 if self.case.recipe['id'] == 'R06' else 29
        @contextmanager
        def watch(owner):
            owner.delivery.counts = {'keyboard': 205, 'mouse_down': clicks, 'mouse_up': clicks}
            yield
        self.input.delivery = SimpleNamespace(watch=watch)
        status = 'passed' if workflow(Mock(pid=51), window) else 'failed'
        return {'cleanup': 'clean', 'retained': [], 'status': status, 'observations': {
            'window': window, 'process': {'pid': 51, 'signature': 'original', 'signature_tz': 'UTC'},
            'focused_window': True, 'normal_close_sent': True, 'desktop_exit': 0}}

    def admit_cli(self, owner):
        self.case.check('installed-artifact-match', True)
        return self.cli

    def command(self, action, image, mountpoint, secret=None):
        self.cli.binding = image, mountpoint
        for item in storage_command_assertions('cli', action):
            self.case.check(item['id'], item['expected'])

    def bind(self):
        self.case.check('created-source-owned', True)
        self.case.check('created-backend-match', True)

    def open(self, instance, phase):
        instance.volume = {'uuid': 'original'}
        instance.open_phase = phase
        for suffix in ('source-chain-match', 'mount-identity-match', 'caller-match', 'writable'):
            self.case.check('open-' + phase + '-' + suffix, True)

    def payload(self, phase):
        self.payloads.append(phase)
        prefix = 'namespace-' if phase == 'namespace' else 'payload-' + phase + '-'
        while (name := self.case.planned['assertions'][len(self.case.steps)]).startswith(prefix):
            self.case.check(name, not self.fail_payload)

    def exercise(self, identifier='S06'):
        recipe = (mac.desktop_storage_recipe if identifier == 'S06' else mac.desktop_handoff_recipe)('macos')
        row = {k: recipe[k] for k in ('key', 'host', 'suite', 'id', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[s['id'] for s in recipe['assertions']])
        self.case = Case(plan(), row, recipe, 'a' * 64, self.root / 'results', self.root / 'work')
        return self.case.run(lambda case: mac.macos_desktop_storage(
            case, self.inputs, self.identity, self.state, self.archive, self.owner))

    def test_desktop_only_seven_phases_and_private_payload(self):
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.cli.command.assert_not_called()
        self.assertEqual(self.payloads, ['write', 'namespace', 'append', 'verify'])
        self.assertEqual(tuple(p[0] for p in self.observer.finish.call_args.args[1]), mac.STORAGE_COMMANDS)
        source, secret, confirmation = self.ui.create.call_args.args
        self.assertEqual(source.name, 'image.dmg')
        self.assertEqual(secret, confirmation)
        self.assertEqual([c.args[:2] for c in self.ui.unlock.call_args_list], [(source, secret)] * 3)
        self.assertEqual(self.observer.wait_action.call_count, 7)
        self.assertFalse(self.observer.finish.call_args.kwargs['refresh'])
        for path in self.case.result_root.rglob('*.json'):
            self.assertNotIn(secret.encode(), path.read_bytes())

    def test_handoff_only_appends_with_the_desktop(self):
        result = self.exercise('R06')
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual([c.args[0] for c in self.cli.command.call_args_list],
                         ['create', 'open-write', 'close-write', 'open-verify', 'close-verify'])
        self.assertEqual(tuple(p[0] for p in self.observer.finish.call_args.args[1]), ('open-append', 'close-append'))
        self.assertEqual(self.ui.unlock.call_args.args[1].encode(), self.cli.command.call_args_list[0].args[3])
        self.assertEqual(self.payloads, ['write', 'namespace', 'append', 'verify'])

    def test_missing_approval_blocks_before_fixture_or_cli(self):
        self.server.readiness.return_value = 'accessibility-approval-unavailable'
        result = self.exercise('R06')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'display'))
        self.assertFalse((self.case.work / 'payload').exists())
        self.cli.command.assert_not_called()
        self.desktop.assert_not_called()

    def test_no_input_monitoring_prevents_fixture_preparation(self):
        self.server.listen_approved.return_value = False
        result = self.exercise()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'display'))
        self.desktop.assert_not_called()
        self.assertFalse((self.case.work / 'payload').exists())

    def test_missing_helper_observer_blocks_before_cli_write(self):
        self.observer.terminal.wait.return_value = True
        result = self.exercise('R06')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.cli.command.assert_not_called()
        self.assertFalse((self.case.work / 'payload').exists())

    def test_partial_input_is_not_replayed_or_replaced_with_cli(self):
        self.ui.submit.side_effect = ValueError('dispatch interrupted')
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.ui.submit.assert_called_once()
        self.cli.command.assert_not_called()

    def test_payload_failure_keeps_first_failure_and_closes_original_row_once(self):
        self.fail_payload = True
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertTrue(result['steps'][-1]['id'].startswith('payload-write-'))
        self.assertEqual(tuple(p[0] for p in self.observer.finish.call_args.args[1]), mac.STORAGE_COMMANDS[:3])

    def test_lost_helper_proof_retains_fixture_and_refuses_cli_reopen(self):
        self.observer.finish.side_effect = ValueError('incomplete')
        result = self.exercise('R06')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'helper-executions-proven')
        self.assertTrue((self.case.work / 'payload').is_dir())
        self.assertEqual(self.cli.command.call_count, 3)

    def test_foreign_volume_prevents_all_input(self):
        self.rows.return_value = False
        self.observer.finish.side_effect = ValueError('no phases')
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        self.ui.create.assert_not_called()
        self.ui.close_row.assert_not_called()

    def test_missing_action_with_a_complete_exit_trace_fails_and_releases_a_detached_image(self):
        from lurker_lab.suites.macos.macos_helper_events import HelperEvent
        self.observer.wait_action.side_effect = ValueError('no action')
        self.observer.finish.side_effect = ValueError('no phases')
        self.observer.finished = True
        self.observer.events = [HelperEvent(30, (51, 2), status=0, desktop_exit=True)]
        result = self.exercise('R06')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'open-append-input-completed')
        self.assertEqual(self.cli.command.call_count, 3)

    def test_unverified_helper_stops_before_next_action(self):
        self.observer.wait_action.side_effect = ValueError('lost helper')
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.ui.unlock.assert_not_called()

    def test_manage_requires_the_sole_original_writable_image(self):
        image = {'image-encrypted': True, 'writeable': True, 'image-path': '/mine'}
        self.assertTrue(mac.only_owned_volume([image], [], [], '/mine'))
        for images, containers, other in [
                ([image, image], [], []), ([image | {'writeable': False}], [], []),
                ([image | {'image-path': '/other'}], [], []), ([image], [], [{}]),
                ([image], [{'Volumes': [{'FileVault': True, 'Locked': False}]}], [])]:
            self.assertFalse(mac.only_owned_volume(images, containers, other, '/mine'))
