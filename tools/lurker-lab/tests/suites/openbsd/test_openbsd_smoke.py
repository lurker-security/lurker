from dataclasses import replace
import platform
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import package_tools
from lurker_lab.suites.openbsd.openbsd_smoke import capture_state, cli_smoke
import test_workspace as fixtures


class OpenbsdNestedStorageOwnershipControls(unittest.TestCase):
    def test_nested_native_timeout_retains_the_original_child_after_the_observer_exits(self):
        fixture = fixtures.WorkspaceAdapterTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        tools = fixture.root/'tools.zip'
        frozen = package_tools(tools)
        inputs = replace(fixture.inputs, tools=fixture.inputs.tools | {'python': sys.executable}, tools_archive=tools, tools_sha256=frozen['sha256'])
        case = fixture.case('S01', host='openbsd')
        activity = {'pid': 12345, 'signature': 'original inert child UTC start', 'signature_tz': 'UTC',
                    'argv': ['/usr/local/bin/sudo', '-n', '/sbin/vnconfig', '-l', 'vnd0']}
        def operation(label, argv, cwd, environment, timeout_seconds):
            atomic_json(case.work/(label+'.json'), {'schema': 1, 'valid': False, 'timed_out': True, 'retained': activity, 'error': 'inert deadline'})
            return {'exit': 124}
        with patch.object(case, 'operation', side_effect=operation):
            _, observed = capture_state(case, inputs, SimpleNamespace(sudo='/usr/local/bin/sudo'), {}, 'storage-before')
        self.assertFalse(observed['valid'])
        self.assertEqual(case.retained[0]['pid'], activity['pid'])
        self.assertEqual(case.retained[0]['signature'], activity['signature'])
        self.assertEqual(case.cleanup, 'unknown')


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD storage observation is required')
class NativeOpenbsdSmokeControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable('lurker', "import sys\nif '--help' in sys.argv: print('lurker create FILE\\nlurker mount FILE\\nlurker unmount FILE\\nlurker encrypt A B\\nlurker decrypt A B');raise SystemExit(0)\nraise SystemExit(17)")
        tools = self.fixture.root/'tools.zip'
        frozen = package_tools(tools)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=tools, tools_sha256=frozen['sha256'])
        self.identity = SimpleNamespace(system='OpenBSD', sudo='/usr/local/bin/sudo')

    def installed(self, case, state):
        case.artifact_sha256 = '3'*64
        case.add_evidence('native-fixture-installation', {'kind': 'tool-protocol-fixture'})
        case.check('installed-artifact-match', True)
        return str(self.binary)

    def run_smoke(self):
        case = self.fixture.case('S01', host='openbsd')
        with patch('lurker_lab.suites.freebsd.freebsd_smoke.installed_candidate', side_effect=self.installed):
            return case.run(lambda current: cli_smoke(current, self.inputs, self.identity, {}))

    def test_help_and_unknown_command_leave_all_native_storage_inventories_unchanged(self):
        result = self.run_smoke()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual(result['steps'][1]['id'], 'storage-inventory-readable')
        self.assertTrue(result['steps'][-1]['observed'])

    def test_successful_unknown_command_is_a_fixed_failed_assertion(self):
        self.binary.write_text(self.binary.read_text().replace('SystemExit(17)', 'SystemExit(0)'))
        result = self.run_smoke()
        self.assertEqual((result['status'], result['steps'][-1]['id']), ('FAIL', 'unknown-exit'))

    def test_missing_native_observer_blocks_before_executing_any_cli_command(self):
        self.identity.sudo = '/missing/native/sudo'
        result = self.run_smoke()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertEqual([step['id'] for step in result['steps']], ['installed-artifact-match'])
