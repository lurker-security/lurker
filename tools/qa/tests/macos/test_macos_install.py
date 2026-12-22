from dataclasses import replace
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.macos.macos_install import cycle_macos, install_macos
import test_workspace as fixtures


class MacInstalledLifecycleProtocolControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        archive = self.root / 'tools.zip'
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=archive, tools_sha256=packaged['sha256'])
        candidate = self.root / 'candidate.dmg'
        candidate.write_bytes(b'inert Mac package protocol bytes')
        sha = sha256_file(candidate)
        self.state = {'staged': {'archive': candidate, 'sha256': sha, 'kind': 'macos-dmg', 'version': '0.1.0',
                                'app': self.root / 'audited-app', 'files': {},
                                'observation': {'valid': True, 'detached': True, 'retained': False,
                                                'source_commit': self.fixture.product['commit'], 'sha256': sha}},
                      'retained': [], 'resources': [], 'pending_cleanup': []}
        self.transaction = 'c' * 32
        self.prefix = '/opt/srv/build/lurker/protected/macos-apps/' + self.transaction
        self.identity = SimpleNamespace(system='Darwin', host_id='macos', arch='arm64', sudo='/usr/bin/sudo')
        self.ready, self.uncertain_prepare, self.uncertain_install, self.busy_remove = True, False, False, False
        self.calls = []

    def operation(self, case, original, label, argv, cwd, environment, timeout_seconds=None, control_input=None):
        if label.startswith('source-'):
            return original(label, argv, cwd, environment, timeout_seconds, control_input)
        # Inert protocol shim only; root copy and native signing are verified by
        # the separate Mac controls. No Mac path or app is changed by this shim.
        self.calls.append(label)
        value, code = {'schema': 1}, 0
        if control_input is not None:
            message = json.loads(control_input)
            if message['action'] == 'prepare' and self.uncertain_prepare:
                value.update(uncertain=True)
                code = 2
            elif message['action'] == 'prepare':
                value.update(ready=self.ready, transaction=self.transaction, sha256=self.state['staged']['sha256'],
                             prefix=self.prefix, files={'bytes_match': True, 'admin_owned': True},
                             initial={'prefix_absent': True}, initial_restored=True)
            else:
                action = message['action']
                if action == 'install' and self.uncertain_install:
                    value.update(uncertain=True)
                    code = 1
                else:
                    absent = action in {'remove', 'restore'}
                    busy = action == 'remove' and self.busy_remove
                    value.update(transaction=self.transaction, action=action, attempt=message['attempt'], exit=75 if busy else 0,
                                 prefix=self.prefix, path=self.prefix + '/Lurker.app/Contents/MacOS/lurker',
                                 sha256=self.state['staged']['sha256'], candidate_processes=[42] if busy else [],
                                 files=None if absent and not busy else {'bytes_match': True, 'admin_owned': True},
                                 initial_restored=absent and not busy)
        else:
            self.assertEqual(argv[:2], ['/usr/bin/hdiutil', 'verify'])
        path = case.work / (label + '-observed.json')
        path.write_bytes(json_bytes(value))
        return {'exit': code, 'status': 'completed', 'argv': argv, 'duration_ms': 1,
                'log': str(path), 'published_log': case.add_log(label, path.read_bytes()), 'retained': False}

    def run_case(self, identifier):
        case = self.fixture.case(identifier, host='macos')
        # The native worker starts package cases without an artifact binding.
        case.artifact_sha256 = None
        original = case._operation
        with patch.object(case, '_operation', side_effect=lambda *args, **kwargs: self.operation(case, original, *args, **kwargs)), \
             patch('lurker_lab.suites.macos.macos_install.administrator_python', return_value='/protected/apple/python3'):
            result = case.run(lambda item: install_macos(item, self.inputs, self.identity, self.state, self.transaction, {'token': 'private-control'})
                              if identifier == 'B05' else cycle_macos(item, self.inputs, self.identity, self.state))
        return case, result

    def test_complete_install_and_cycle_preserve_the_native_artifact_identity(self):
        _, installed = self.run_case('B05')
        self.assertEqual(installed['status'], 'PASS')
        self.assertEqual(self.state['installed']['layout'], 'macos')
        self.assertEqual(self.state['installed']['transaction'], self.transaction)
        self.assertFalse(self.state['package_transaction']['restored'])
        _, cycled = self.run_case('B06')
        self.assertEqual(cycled['status'], 'PASS')
        self.assertEqual(cycled['cleanup'], 'clean')
        self.assertTrue(self.state['package_transaction']['restored'])
        self.assertEqual(cycled['artifact_sha256'], installed['artifact_sha256'])

    def test_existing_namespace_conflict_blocks_without_installing(self):
        self.ready = False
        _, result = self.run_case('B05')
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertIsNone(result['artifact_sha256'])
        self.assertNotIn('package-install', self.calls)
        self.assertNotIn('package_transaction', self.state)

    def test_failed_preparation_does_not_claim_a_native_package_artifact(self):
        self.uncertain_prepare = True
        case, result = self.run_case('B05')
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'initial-installation-restorable')
        self.assertIsNone(result['artifact_sha256'])
        self.assertTrue(case.retained)
        self.assertNotIn('artifacts', self.state)
        self.assertNotIn('package-install', self.calls)

    def test_uncertain_installation_retains_ownership_without_automatic_restoration(self):
        self.uncertain_install = True
        case, result = self.run_case('B05')
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['artifact_sha256'], self.state['artifacts'][0]['sha256'])
        self.assertEqual(result['cleanup'], 'unknown')
        self.assertTrue(case.retained)
        self.assertNotIn('cleanup-package-restore', self.calls)
        self.assertFalse(self.state['package_transaction']['restored'])

    def test_busy_removal_keeps_the_original_failure_when_declared_restoration_succeeds(self):
        self.assertEqual(self.run_case('B05')[1]['status'], 'PASS')
        self.busy_remove = True
        _, result = self.run_case('B06')
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'candidate-remove-exit')
        self.assertEqual(result['steps'][-1]['observed'], 75)
        self.assertEqual(result['cleanup'], 'clean')
        self.assertTrue(self.state['package_transaction']['restored'])
        self.assertNotIn('package-reinstall', self.calls)
