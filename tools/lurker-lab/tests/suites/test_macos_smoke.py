from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_lab.suites.macos.macos_smoke import cli_smoke
import test_workspace as fixtures


class MacSmokeProtocolControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable('inert-mac-cli', r"""
import sys
if sys.argv[1:] == ['lurker-lab-unrecognized-subcommand']:
    raise SystemExit(17)
if sys.argv[1:] == ['--help']:
    print('lurker create FILE\nlurker mount FILE\nlurker unmount FILE\nlurker encrypt A B\nlurker decrypt A B')
""")
        self.observations = [{'valid': True, 'disks': ['native-control-disk'], 'images': []}] * 2
        self.timeout = None

    def installed(self, case, state):
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def capture(self, case, inputs, environment, label):
        observed = self.observations.pop(0)
        case.add_evidence(label, observed)
        log = case.add_log(label, b'inert native observer protocol control')
        if self.timeout == label:
            case.retained.append({'kind': 'process', 'pid': 42, 'signature': 'inert-control-only', 'reason': 'timeout'})
            case.cleanup = 'unknown'
        return {'argv': ['inert-native-observer'], 'exit': 124 if self.timeout == label else 0, 'duration_ms': 1, 'published_log': log}, observed

    def run_case(self):
        case = self.fixture.case('S01', host='macos')
        with patch('lurker_lab.suites.freebsd.freebsd_smoke.installed_candidate', side_effect=self.installed), \
             patch('lurker_lab.suites.macos.macos_smoke.capture_state', side_effect=self.capture):
            return case.run(lambda current: cli_smoke(current, self.fixture.inputs, SimpleNamespace(system='Darwin'), {}))

    def test_help_and_unknown_command_leave_native_storage_unchanged(self):
        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual([step['id'] for step in result['steps']],
                         ['installed-artifact-match', 'storage-inventory-readable', 'help-exit', 'help-subcommands',
                          'unknown-completed', 'unknown-exit', 'storage-unchanged'])
        self.assertEqual(result['steps'][-2]['observed'], 17)

    def test_successful_unknown_command_fails_the_smoke_case(self):
        self.binary.write_text(self.binary.read_text().replace('SystemExit(17)', 'SystemExit(0)'))
        result = self.run_case()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'unknown-exit'))

    def test_unavailable_initial_observation_blocks_before_executing_the_product(self):
        self.observations = [{'valid': False, 'error': 'inert missing observer control'}]
        result = self.run_case()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertEqual(len(result['steps']), 1)

    def test_retained_initial_observer_is_a_timeout_failure_and_cannot_be_a_skip(self):
        self.timeout = 'storage-before'
        result = self.run_case()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'unknown'))
        self.assertEqual(result['steps'][-1]['id'], 'storage-inventory-readable')

    def test_retained_final_observer_cannot_pass_with_an_unchanged_snapshot(self):
        self.timeout = 'storage-after'
        result = self.run_case()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('FAIL', 'timeout', 'unknown'))
        self.assertEqual(result['steps'][-1]['id'], 'storage-unchanged')

    def test_changed_native_storage_fails_the_fixed_final_comparison(self):
        self.observations[1] = {'valid': True, 'disks': ['different-native-control-disk'], 'images': []}
        result = self.run_case()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'storage-unchanged'))
