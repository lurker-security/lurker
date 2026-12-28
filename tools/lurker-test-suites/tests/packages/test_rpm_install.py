from dataclasses import replace
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import historical_tools  # noqa: F401
from lurker_lab.common.records import json_bytes
from lurker_build.common.source import package_tools
from lurker_lab.common.formats.linux_payload import PUBLIC
from lurker_lab.suites.packages.rpm_install import cycle_rpm, install_rpm
import test_workspace as fixtures


class RpmLifecycleProtocolControls(unittest.TestCase):
    installer, cycler = staticmethod(install_rpm), staticmethod(cycle_rpm)
    builder_name = 'build_rpm'
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        archive = self.fixture.root/'tools.zip'
        frozen = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=archive, tools_sha256=frozen['sha256'])
        self.identity = SimpleNamespace(host_id='fedora', system='Linux', distribution='fedora', arch='x86_64', sudo='/usr/bin/sudo')
        self.state = {'artifacts': [], 'retained': [], 'resources': [], 'pending_cleanup': []}
        self.transaction, self.sha = 'a'*32, 'b'*64
        self.calls = []
        self.conflicts = set()
        self.existing, self.uncertain, self.prepare_timeout, self.wrong_attempt, self.busy_remove = False, False, False, False, False
        self.install_exit = 0

    def builder(self, case, inputs, identity, state, assets, kind):
        self.assertEqual(kind, self.builder_name[6:])
        case.check('native-package-exit', 0)
        case.artifact_sha256 = self.sha
        case.check('native-package-valid', True)
        candidate = {'path': self.fixture.root/'inert.rpm', 'sha256': self.sha, 'bytes': 8, 'files': {}, 'version': '0.1.0',
                     'architecture': 'x86_64', 'distribution': self.identity.distribution, 'glibc_floor': '2.39'}
        state['candidate'] = candidate
        return candidate

    def operation(self, case, original, label, argv, cwd, environment, timeout_seconds=None, control_input=None):
        if label.startswith('source-'):
            return original(label, argv, cwd, environment, timeout_seconds, control_input)
        self.calls.append(label)
        code, data = 0, b''
        if label == 'initial-package-query':
            if self.identity.host_id == 'gentoo':
                code, data = 0, b'app-crypt/lurker-0.1.0\n' if self.existing else b''
            else:
                code = 0 if self.existing else 1
                data = (b'lurker 0.1.0-1\n' if self.existing else b"error: package 'lurker' was not found\n") if self.identity.host_id == 'archlinux' else (b'lurker\t0.1.0\t1\tx86_64\n' if self.existing else b'package lurker is not installed\n')
        elif control_input is not None:
            request = json.loads(control_input)
            if request['action'] == 'prepare':
                self.assertEqual(request['candidate']['distribution'], self.identity.distribution)
                self.assertEqual(request['candidate']['source_commit'], self.fixture.product['commit'])
                value = {'schema': 1, 'ready': True, 'transaction': self.transaction}
                if self.prepare_timeout:
                    code, value = 124, {'schema': 1, 'timed_out': True, 'retained': {'pid': 42, 'signature': 'inert UTC start', 'signature_tz': 'UTC'}}
            elif request['action'] == 'install' and self.uncertain:
                code, value = 1, {'schema': 1, 'uncertain': True}
            else:
                action = request['action']
                failed = action == 'install' and self.install_exit != 0
                busy = action == 'remove' and self.busy_remove
                absent = action in {'remove', 'restore'} and not busy or failed
                value = {'schema': 1, 'transaction': self.transaction, 'action': action, 'attempt': 'f'*32 if self.wrong_attempt else request['attempt'],
                         'sha256': self.sha, 'path': '/usr/lib/lurker/bin/lurker', 'initial_restored': absent,
                         'exit': self.install_exit if failed else 75 if busy else 0, 'candidate_processes': [],
                         'files': {'bytes_match': not absent, 'admin_owned': True}}
            data = json_bytes(value)
        else:
            self.assertEqual(label, 'initial-package-audit')
            if self.identity.host_id in {'fedora', 'opensuse'}:
                self.assertEqual((argv[-1], timeout_seconds), ('--verifydb', 300))
            if self.identity.host_id == 'archlinux':
                data = b'No database errors have been found!\n'
        path = case.work/(label + '-protocol.json')
        path.write_bytes(data)
        return {'exit': code, 'status': 'completed', 'argv': argv, 'duration_ms': 1, 'log': str(path),
                'published_log': case.add_log(label, data), 'retained': False}

    def run_case(self, identifier):
        case = self.fixture.case(identifier, host=self.identity.host_id)
        original = case._operation
        original_lexists = os.path.lexists
        native_paths = {'/usr/lib/lurker', *('/' + name for name in PUBLIC)}

        def lexists(path):
            return path in self.conflicts if path in native_paths else original_lexists(path)

        with patch.object(case, '_operation', side_effect=lambda *args, **kwargs: self.operation(case, original, *args, **kwargs)), \
             patch('lurker_lab.suites.linux.linux_install.administrator_python', return_value='/usr/bin/python3.15'), \
             patch('lurker_lab.suites.linux.linux_install.os.path.lexists', side_effect=lexists), \
             patch('lurker_build.engine.linux_build.build_linux', side_effect=self.builder):
            value = case.run(lambda current: self.installer(current, self.inputs, self.identity, self.state, {}, self.transaction, {'token': 'inert-control'})
                             if identifier == 'B05' else self.cycler(current, self.inputs, self.identity, self.state))
        return case, value

    def test_successful_install_and_cycle_bind_the_same_candidate_and_restore_initial_absence(self):
        _, installed = self.run_case('B05')
        self.assertEqual(installed['status'], 'PASS')
        self.assertEqual(self.state['installed']['path'], '/usr/lib/lurker/bin/lurker')
        _, cycled = self.run_case('B06')
        self.assertEqual((cycled['status'], cycled['cleanup']), ('PASS', 'clean'))
        self.assertEqual(cycled['artifact_sha256'], installed['artifact_sha256'])
        self.assertTrue(self.state['package_transaction']['restored'])

    def test_existing_registration_blocks_before_the_builder_or_root_preparation(self):
        self.existing = True
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertNotIn('package-prepare', self.calls)
        self.assertNotIn('candidate', self.state)

    def test_foreign_launcher_blocks_before_the_builder_or_root_preparation(self):
        self.conflicts.add('/usr/bin/lurker')
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertNotIn('package-prepare', self.calls)
        self.assertNotIn('candidate', self.state)

    def test_known_installation_failure_preserves_its_assertion_after_declared_restore(self):
        self.install_exit = 17
        _, result = self.run_case('B05')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['steps'][-1]['observed']), ('FAIL', 'candidate-install-exit', 17))
        self.assertEqual(result['cleanup'], 'clean')
        self.assertTrue(self.state['package_transaction']['restored'])

    def test_uncertain_installation_retains_ownership_without_automatic_restore(self):
        self.uncertain = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'unknown'))
        self.assertTrue(case.retained)
        self.assertNotIn('cleanup-package-restore', self.calls)

    def test_preparation_deadline_retains_the_nested_native_process_and_utc_identity(self):
        self.prepare_timeout = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'unknown'))
        self.assertEqual(case.retained[0]['signature_tz'], 'UTC')
        self.assertNotIn('package_transaction', self.state)

    def test_response_from_another_attempt_cannot_admit_installed_bytes(self):
        self.wrong_attempt = True
        case, result = self.run_case('B05')
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'unknown'))
        self.assertEqual(case.retained[0]['reason'], 'protocol')
        self.assertNotIn('installed', self.state)

    def test_busy_removal_keeps_its_failed_assertion_after_a_later_declared_restore(self):
        self.assertEqual(self.run_case('B05')[1]['status'], 'PASS')
        self.busy_remove = True
        _, result = self.run_case('B06')
        self.assertEqual((result['status'], result['steps'][-1]['id'], result['steps'][-1]['observed']), ('FAIL', 'candidate-remove-exit', 75))
        self.assertEqual(result['cleanup'], 'clean')
        self.assertTrue(self.state['package_transaction']['restored'])
        self.assertNotIn('package-reinstall', self.calls)

    def test_changed_transaction_format_is_rejected_before_any_privileged_action(self):
        self.assertEqual(self.run_case('B05')[1]['status'], 'PASS')
        self.state['package_transaction']['kind'] = 'rpm' if self.identity.host_id == 'archlinux' else 'arch'
        with self.assertRaisesRegex(ValueError, 'admitted host format'):
            self.run_case('B06')
        self.assertNotIn('package-probe', self.calls)
