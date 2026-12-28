from dataclasses import replace
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes
from lurker_build.common.source import package_tools
from lurker_lab.suites.openbsd.openbsd_install import cycle_openbsd, install_openbsd
import test_workspace as fixtures


class OpenbsdLifecycleReceiptControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        archive = self.fixture.root/'tools.zip'
        frozen = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools_archive=archive, tools_sha256=frozen['sha256'])
        self.identity = SimpleNamespace(system='OpenBSD', host_id='openbsd', sudo='/usr/local/bin/sudo')
        self.state = {'artifacts': [], 'retained': [], 'resources': [], 'pending_cleanup': []}
        self.transaction, self.sha = 'a'*32, 'b'*64
        self.calls = []
        self.existing, self.uncertain, self.wrong_attempt, self.timeout = False, False, False, False
        self.install_exit = 0
        self.memory_ready = True

    def builder(self, case, inputs, identity, state):
        case.check('native-package-exit', 0)
        case.check('native-package-valid', True)
        case.artifact_sha256 = self.sha
        candidate = {'path': self.fixture.root/'inert.tgz', 'sha256': self.sha, 'bytes': 8, 'files': {}, 'version': '0.1.0',
                     'release': '8.0', 'architecture': 'amd64', 'wantlibs': [], 'dependencies': {},
                     'source_commit': self.fixture.product['commit'], 'native': {}}
        state['candidate'] = candidate
        return candidate

    def operation(self, case, original, label, argv, cwd, environment, timeout_seconds=None, control_input=None):
        if label.startswith('source-'):
            return original(label, argv, cwd, environment, timeout_seconds, control_input)
        self.calls.append(label)
        code, data = 0, b''
        if label == 'native-memory-map-prerequisite':
            data = b'1\n' if self.memory_ready else b'0\n'
        elif label == 'initial-package-query':
            code, data = (0, b'lurker-0.1.0\n') if self.existing else (1, b'')
        else:
            request = json.loads(control_input)
            action = request['action']
            value = {'schema': 1, 'transaction': self.transaction, 'sha256': self.sha}
            if action == 'prepare':
                self.assertEqual(request['candidate']['source_commit'], self.fixture.product['commit'])
                self.assertEqual(request['candidate']['release'], '8.0')
                value['ready'] = True
                if self.timeout:
                    code, value = 124, {'schema': 1, 'timed_out': True, 'retained': {'pid': 42, 'signature': 'original inert UTC start', 'signature_tz': 'UTC'}}
            elif action == 'install' and self.uncertain:
                code, value = 1, {'schema': 1, 'uncertain': True}
            else:
                failed = action == 'install' and self.install_exit != 0
                absent = action in {'remove', 'restore'} or failed
                value.update(action=action, attempt='f'*32 if self.wrong_attempt else request['attempt'], path='/usr/local/bin/lurker',
                             exit=self.install_exit if failed else 0, stage='restored' if action == 'restore' else 'removed' if action == 'remove' else 'installed',
                             initial_restored=absent, candidate_processes=[], files={'bytes_match': not absent, 'admin_owned': True})
            data = json_bytes(value)
        path = case.work/(label+'-protocol.json')
        path.write_bytes(data)
        return {'exit': code, 'status': 'completed', 'argv': argv, 'duration_ms': 1, 'log': str(path),
                'published_log': case.add_log(label, data), 'retained': False}

    def run_case(self, identifier):
        case = self.fixture.case(identifier, host='openbsd')
        original = case._operation
        with patch.object(case, '_operation', side_effect=lambda *args, **kwargs: self.operation(case, original, *args, **kwargs)), \
                patch('lurker_lab.suites.openbsd.openbsd_install.administrator_python', return_value='/usr/local/bin/python3.14'), \
                patch('lurker_lab.suites.openbsd.openbsd_install.root_path', return_value=self.fixture.root), \
                patch('lurker_build.engine.openbsd_build.build_openbsd', side_effect=self.builder):
            result = case.run(lambda current: install_openbsd(current, self.inputs, self.identity, self.state, self.transaction, {'token': 'inert-control'})
                              if identifier == 'B05' else cycle_openbsd(current, self.inputs, self.identity, self.state))
        return case, result

    def test_install_and_shared_cycle_preserve_candidate_identity_and_restore_initial_absence(self):
        _, installed = self.run_case('B05')
        self.assertEqual(installed['status'], 'PASS')
        self.assertEqual(self.state['installed']['path'], '/usr/local/bin/lurker')
        self.assertEqual(self.state['installed']['layout'], 'openbsd')
        _, cycled = self.run_case('B06')
        self.assertEqual((cycled['status'], cycled['cleanup']), ('PASS', 'clean'))
        self.assertEqual(cycled['artifact_sha256'], installed['artifact_sha256'])
        self.assertTrue(self.state['package_transaction']['restored'])

    def test_existing_registration_blocks_before_the_builder_or_preparation(self):
        self.existing = True
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertNotIn('package-prepare', self.calls)
        self.assertNotIn('candidate', self.state)

    def test_known_install_failure_keeps_its_original_assertion_after_declared_restore(self):
        self.install_exit = 17
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['steps'][-1]['observed']), ('FAIL', 'candidate-install-exit', 17))
        self.assertEqual(result['cleanup'], 'clean')
        self.assertTrue(self.state['package_transaction']['restored'])

    def test_uncertain_install_retains_ownership_and_prevents_automatic_restore(self):
        self.uncertain = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'unknown'))
        self.assertTrue(case.retained)
        self.assertNotIn('cleanup-package-restore', self.calls)

    def test_preparation_timeout_retains_original_nested_pid_and_utc_signature(self):
        self.timeout = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'unknown'))
        self.assertEqual(case.retained[0]['pid'], 42)
        self.assertEqual(case.retained[0]['signature_tz'], 'UTC')
        self.assertNotIn('package_transaction', self.state)

    def test_response_from_another_attempt_cannot_admit_installed_bytes(self):
        self.wrong_attempt = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'unknown'))
        self.assertTrue(case.retained)
        self.assertNotIn('installed', self.state)

    def test_wrong_native_format_is_rejected_before_a_privileged_action(self):
        self.assertEqual(self.run_case('B05')[1]['status'], 'PASS')
        self.state['package_transaction']['kind'] = 'pkg'
        with self.assertRaisesRegex(ValueError, 'admitted native format'):
            self.run_case('B06')
        self.assertNotIn('package-probe', self.calls)


    def test_missing_native_map_access_blocks_before_building_or_preparing_a_candidate(self):
        self.memory_ready = False
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertNotIn('initial-package-query', self.calls)
        self.assertNotIn('candidate', self.state)
