import os
import platform
import tempfile
from types import SimpleNamespace
import unittest

from lurker_lab.common.recipes.netbsd_inputs import administrator_directory, dependency_paths, observe_inputs
import test_workspace as fixtures


class NetbsdInputControls(unittest.TestCase):
    def test_wrong_native_stage_and_login_user_database_paths_are_rejected(self):
        with self.assertRaises(ValueError):
            dependency_paths({'os': 'other'})
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                administrator_directory(directory)
        with self.assertRaises(ValueError):
            administrator_directory('relative/database')

    def test_wrong_host_is_rejected_before_any_native_tool_is_run(self):
        with self.assertRaises(ValueError):
            observe_inputs(None, None, SimpleNamespace(system='Linux', host_id='netbsd'), {'os': 'NetBSD'})


@unittest.skipUnless(platform.system() == 'NetBSD', 'native NetBSD package ownership is required')
class NativeNetbsdInputControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.identity = SimpleNamespace(system='NetBSD', host_id='netbsd', release=platform.release(), sudo='/usr/pkg/bin/sudo')
        self.manifest = {'os': 'NetBSD', 'native_dependencies': [], 'host_tools': {'sudo': '/usr/pkg/bin/sudo'}}

    def test_native_owner_and_database_context_are_observed_with_a_clean_native_environment(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] == 'native-package-valid']
        case = self.fixture.case('B05', configure, host='netbsd')
        observed = {}
        def run(current):
            observed.update(observe_inputs(current, self.fixture.inputs, self.identity, self.manifest))
            current.check('native-package-valid', True)
        result = case.run(run)
        self.assertEqual(result['status'], 'PASS')
        self.assertTrue(any(name.startswith('sudo-') for name in observed['dependencies']))
        sudo = observed['paths']['/usr/pkg/bin/sudo']
        self.assertRegex(sudo['sha256'], '^[a-f0-9]{64}$')
        self.assertEqual(sudo['privileged_hash'], not os.access('/usr/pkg/bin/sudo', os.R_OK))
        self.assertEqual(len(observed['native_tools']), 6)

    def test_external_library_bytes_must_still_match_the_verified_stage(self):
        manifest = {**self.manifest, 'native_dependencies': [{'dependencies': [{'bundled': False, 'path': '/usr/pkg/bin/python3.14', 'sha256': '0'*64}]}]}
        with self.assertRaises(ValueError):
            dependency_paths(manifest)
