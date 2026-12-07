from pathlib import Path
import platform
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.openbsd_inputs import dependency_paths, native_toolchain, observe_inputs
from lurker_lab.suites.openbsd_context import verify_context
from lurker_lab.suites.native_probe import native_query
import test_workspace as fixtures


class OpenbsdInputBoundaryControls(unittest.TestCase):
    def test_wrong_host_and_stage_fail_before_any_native_query(self):
        with self.assertRaises(ValueError):
            dependency_paths({'os': 'other'})
        with self.assertRaises(ValueError):
            observe_inputs(None, None, SimpleNamespace(system='Linux', host_id='openbsd'), {'os': 'OpenBSD'})
        with patch('platform.system', return_value='NetBSD'), self.assertRaises(ValueError):
            native_toolchain()


@unittest.skipUnless(platform.system() == 'OpenBSD', 'native OpenBSD package ownership and protected OS Perl are required')
class NativeOpenbsdInputControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.identity = SimpleNamespace(system='OpenBSD', host_id='openbsd', release=platform.release(), arch=platform.machine())
        self.manifest = {'os': 'OpenBSD', 'native_dependencies': [], 'host_tools': {'sudo': '/usr/local/bin/sudo'}}

    def test_native_package_and_base_library_inputs_include_the_complete_perl_toolchain(self):
        def configure(recipe):
            recipe['assertions'] = [item for item in recipe['assertions'] if item['id'] == 'native-package-valid']
        case = self.fixture.case('B05', configure, host='openbsd')
        observed = {}
        def run(current):
            observed.update(observe_inputs(current, self.fixture.inputs, self.identity, self.manifest))
            current.check('native-package-valid', True)
        result = case.run(run)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(observed['database'], '/var/db/pkg')
        self.assertTrue(any(name.startswith('security/sudo') for name in observed['dependencies']))
        self.assertRegex(observed['paths']['/usr/local/bin/sudo']['sha256'], '^[a-f0-9]{64}$')
        self.assertIn('/usr/libdata/perl5/OpenBSD/PkgAdd.pm', observed['toolchain']['files'])
        self.assertIn('/usr/bin/perl', observed['toolchain']['files'])
        self.assertTrue(any(value.startswith('xkbcommon.') for value in observed['wantlibs']))
        journal = case.work/'context-verification'
        journal.mkdir()
        counter = 0
        def query(argv):
            nonlocal counter
            counter += 1
            value = native_query(journal, 'query-'+str(counter), argv, timeout=30, limit=1024**2)
            return {'exit': value['exit'], 'stdout': Path(value['stdout']['path']).read_text(),
                    'stderr': Path(value['stderr']['path']).read_text()}
        self.assertTrue(verify_context(observed, query)['valid'])

    def test_external_dependency_bytes_must_match_the_verified_stage(self):
        manifest = self.manifest | {'native_dependencies': [{'dependencies': [{'bundled': False, 'path': '/usr/local/bin/python3.14',
                                                                              'sha256': '0'*64, 'name': 'python3.14'}]}]}
        with self.assertRaises(ValueError):
            dependency_paths(manifest)

    def test_user_controlled_module_search_roots_cannot_be_observed_as_native_tools(self):
        with patch('lurker_lab.suites.openbsd_inputs.PERL_ROOTS', (str(self.fixture.root),)), self.assertRaises(ValueError):
            native_toolchain()
