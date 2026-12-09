import json
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd_build_prerequisites import bsd_build_prerequisites
from lurker_lab.suites.release import build_unix
import test_workspace as fixtures


class BsdBuildPrerequisitesTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.case = self.fixture.case('B04', host='freebsd')
        self.identity = SimpleNamespace(system='FreeBSD', arch='amd64')
        self.inputs = self.fixture.inputs
        self.pkg_config = self.fixture.executable('pkg-config-fixture', 'raise SystemExit(1)')
        self.paths = {'pkg-config': str(self.pkg_config)}
        self.enterContext(patch('lurker_lab.suites.bsd_build_prerequisites.shutil.which',
                                side_effect=lambda name, **kwargs: self.paths.get(name, sys.executable)))

    def run_build(self):
        return self.case.run(lambda current: build_unix(current, self.inputs, self.identity,
                                                       self.fixture.root / 'cache', {}))

    def test_missing_yasm_blocks_before_the_product_builder(self):
        self.paths['yasm'] = None
        result = self.run_build()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        self.assertEqual([step['id'] for step in result['steps']], ['source-clean'])
        evidence = json.loads((self.case.result_root / next(p for p in result['evidence']
                              if p.endswith('-blocked-probe.json'))).read_bytes())
        self.assertEqual(evidence['missing'], ['yasm'])
        self.assertFalse((self.case.work / 'native-build-exit').exists())

    def test_missing_pcsc_or_fuse_blocks_with_the_native_probe_log(self):
        result = self.run_build()
        self.assertEqual((result['status'], result['reason']), ('BLOCKED', 'setup'))
        operation = json.loads((self.case.result_root / next(p for p in result['evidence']
                               if p.endswith('-bsd-build-libraries-command.json'))).read_bytes())
        self.assertEqual(operation['argv'], [str(self.pkg_config), '--exists', 'fuse', 'libpcsclite'])
        self.assertEqual(operation['exit'], 1)
        self.assertFalse((self.case.work / 'native-build-exit').exists())

    def test_available_libraries_do_not_add_or_satisfy_product_assertions(self):
        self.pkg_config.write_text('#!' + sys.executable + '\nraise SystemExit(0)\n')
        bsd_build_prerequisites(self.case, self.inputs, self.identity)
        self.assertEqual(self.case.steps, [])
        self.assertEqual(self.case.status, 'PASS')
        self.assertTrue(any(p.endswith('-bsd-build-libraries-command.json') for p in self.case.evidence))

    def test_non_bsd_and_unselected_backend_need_no_bsd_tools(self):
        with patch('lurker_lab.suites.bsd_build_prerequisites.shutil.which', side_effect=AssertionError('foreign probe')):
            bsd_build_prerequisites(self.case, self.inputs, SimpleNamespace(system='Linux'))
            case = self.fixture.case('B04', host='openbsd',
                                     configure=lambda recipe: recipe['parameters'].update(backends=[]))
            bsd_build_prerequisites(case, self.inputs, SimpleNamespace(system='OpenBSD'))
        self.assertEqual(self.case.evidence, [])

    def test_probe_timeout_cannot_be_reclassified_as_a_setup_block(self):
        original = self.case.operation
        def operation(label, *args, **kwargs):
            if label != 'bsd-build-libraries': return original(label, *args, **kwargs)
            self.case.cleanup = 'unknown'
            self.case.retained.append({'kind': 'process', 'pid': 42, 'signature': 'fixed control', 'reason': 'timeout'})
            return {'status': 'timeout', 'exit': None, 'argv': [str(self.pkg_config)],
                    'duration_ms': 30000, 'published_log': None}
        with patch.object(self.case, 'operation', side_effect=operation):
            result = self.run_build()
        self.assertEqual((result['status'], result['reason']), ('FAIL', 'timeout'))
        self.assertEqual(result['steps'][-1]['id'], 'native-build-exit')
        self.assertTrue(self.case.retained)


if __name__ == '__main__':
    unittest.main()
