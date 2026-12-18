"""Inert script controls. Only an installed native run qualifies the desktop."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.macos import macos_desktop_mismatch as mac
from lurker_lab.suites.cases import Case
from test_schema import plan


class MacDesktopMismatchTest(unittest.TestCase):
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

        def admitted(case, state):
            case.check('installed-artifact-match', True)
            case.artifact_sha256 = 'a' * 64
            case.check('installed-desktop-admitted', True)
            return {'binary': str(self.root / 'lurker-desktop'), 'sha256': 'd' * 64}

        self.enterContext(patch.object(mac, 'installed_desktop', side_effect=admitted))
        self.enterContext(patch.object(mac, 'trusted_path', side_effect=Path))
        self.enterContext(patch.object(mac, 'installed_package_unchanged', return_value={'admin_owned': True, 'bytes_match': True}))
        self.server = self.enterContext(patch.object(mac, 'MacWindowServer')).return_value
        self.server.readiness.return_value = None
        self.inventory = self.enterContext(patch.object(mac, 'capture_state', return_value=(None, {'valid': True})))
        self.observer = self.enterContext(patch.object(mac, 'MacHelperObserver')).return_value.__enter__.return_value
        self.observer.terminal.wait.return_value = False
        self.observer.process.poll.return_value = None
        self.observer.control.side_effect = [45, 46]
        self.observer.finish.return_value = {'control_executions': 2, 'control_exits': 2, 'desktop_helper_executions': 0}
        self.input = self.enterContext(patch.object(mac, 'MacWindowInput')).return_value
        self.ui = self.enterContext(patch.object(mac, 'MacStorageControls')).return_value
        self.desktop = self.enterContext(patch.object(mac, 'run_desktop', side_effect=self.desktop_run))

    def desktop_run(self, request, root, server, *, workflow, environment):
        window = {'pid': 51, 'window': 4, 'width': 1160, 'height': 848}
        self.assertTrue('HOME' in environment)
        pairs = len(str(self.case.work / 'target' / 'refused.dmg')) + 6 + 4 * 32
        self.input.delivery.counts = {'keyboard': pairs * 2 + 24, 'mouse_down': 5, 'mouse_up': 5}
        status = 'passed' if workflow(Mock(pid=51), window) else 'failed'
        return {'cleanup': 'clean', 'retained': [], 'status': status, 'observations': {
            'window': window, 'process': {'pid': 51, 'signature': 'original', 'signature_tz': 'UTC'},
            'focused_window': True, 'software_backend_requested': True, 'normal_close_sent': True, 'desktop_exit': 0}}

    def exercise(self):
        recipe = mac.macos_desktop_mismatch_recipe()
        row = {k: recipe[k] for k in ('key', 'host', 'suite', 'id', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[s['id'] for s in recipe['assertions']])
        self.case = Case(plan(), row, recipe, 'a' * 64, self.root / 'results', self.root / 'work')
        return self.case.run(lambda case: mac.macos_desktop_mismatch(
            case, self.inputs, self.identity, self.state, self.owner))

    def test_unequal_equal_restored_then_private_refusal(self):
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        path, first, second = self.ui.create.call_args.args
        self.assertEqual(path, self.case.work / 'target' / 'refused.dmg')
        self.assertNotEqual(first, second)
        self.assertEqual([c.args[0] for c in self.ui.replace.call_args_list], [first, second])
        self.assertEqual([c[0] for c in self.ui.mock_calls],
                         ['create', 'replace', 'replace', 'submit', 'verify'])
        self.ui.submit.assert_called_once_with('mismatch')
        self.observer.finish.assert_called_once_with(51, [], controls=(45, 46))
        for evidence in self.case.result_root.rglob('*.json'):
            for secret in (first, second):
                self.assertNotIn(secret.encode(), evidence.read_bytes())

    def test_added_target_fails_and_is_preserved(self):
        def add_file(action):
            (self.case.work / 'target' / 'other').touch()
        self.ui.submit.side_effect = add_file
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'target-directory-preserved')
        self.assertTrue((self.case.work / 'target' / 'other').is_file())

    def test_added_home_directory_fails(self):
        self.ui.submit.side_effect = lambda action: (self.case.work / 'home' / 'new').mkdir()
        result = self.exercise()
        self.assertEqual(result['steps'][-1]['id'], 'private-home-unchanged')
        self.assertEqual(result['status'], 'FAIL')

    def test_missing_monitoring_blocks_before_first_control(self):
        self.server.listen_approved.return_value = False
        result = self.exercise()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'display'))
        self.observer.control.assert_not_called()
        self.desktop.assert_not_called()

    def test_lost_delivery_fails_without_retry(self):
        self.ui.submit.side_effect = ValueError('lost focus')
        result = self.exercise()
        self.ui.submit.assert_called_once()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'private-input-completed')

    def test_unexpected_execution_invalidates_refusal(self):
        self.observer.finish.side_effect = ValueError('unexpected exec')
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'helper-execution-absence')

    def test_inventory_change_fails_and_retains(self):
        self.inventory.side_effect = [(None, {'valid': True}), (None, {'valid': False})]
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'storage-unchanged')

    def test_missing_click_cannot_pass_on_helper_silence(self):
        self.ui.submit.side_effect = lambda action: self.input.delivery.counts.update(mouse_down=0, mouse_up=0)
        result = self.exercise()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'mismatch-submit-delivered')

    def test_changed_helper_is_not_executed_for_second_control(self):
        self.ui.submit.side_effect = lambda action: self.helper.write_bytes(b'changed')
        result = self.exercise()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.observer.control.assert_called_once()
        self.observer.finish.assert_not_called()
