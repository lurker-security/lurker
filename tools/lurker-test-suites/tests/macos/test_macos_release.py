from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import historical_tools  # noqa: F401
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import package_tools
from lurker_build.engine.macos_release import build_macos
import test_workspace as fixtures


class MacReleaseProtocolControls(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.source = self.fixture.root, self.fixture.source
        tools = self.root / 'tools.zip'
        record = package_tools(tools)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {'python': sys.executable},
                              tools_archive=tools, tools_sha256=record['sha256'])
        self.identity = SimpleNamespace(system='Darwin', host_id='macos', arch='arm64')
        self.audit_valid, self.audit_retained, self.bad_digest = True, False, False
        self.worker_calls = []

    def execute(self, case, label, argv, cwd, environment, **kwargs):
        if label not in {'native-build-exit', 'staged-manifest-valid'}:
            return self.original_operation(label, argv, cwd, environment, **kwargs)
        # Protocol fixture only. Native compile/sign/image controls are separate;
        # this shim never represents Mac product or backend qualification.
        self.worker_calls.append((label, kwargs))
        request = read_json(argv[argv.index('--request') + 1])
        self.assertEqual(sha256_file(argv[argv.index('--request') + 1]), argv[argv.index('--sha256') + 1])
        journal = Path(argv[argv.index('--journal') + 1])
        journal.mkdir(mode=0o700)
        output = Path(argv[argv.index('--output') + 1])
        if label == 'native-build-exit':
            candidate = self.source / 'dist/Lurker-0.1.0-macos-arm64.dmg'
            candidate.parent.mkdir()
            candidate.write_bytes(b'inert Mac protocol artifact')
            atomic_json(journal / 'inputs.json', {'source_commit': self.fixture.product['commit']})
            value = {'schema': 1, 'built': True, 'source_commit': self.fixture.product['commit'], 'candidate': str(candidate),
                     'sha256': '0' * 64 if self.bad_digest else sha256_file(candidate), 'bytes': candidate.stat().st_size,
                     'inputs': str(journal / 'inputs.json'), 'inputs_sha256': sha256_file(journal / 'inputs.json')}
            exit_value = 0
        else:
            (journal / 'Lurker.app').mkdir()
            atomic_json(journal / 'app-audit.json', {'files': {}})
            value = {'schema': 1, 'valid': self.audit_valid, 'retained': self.audit_retained, 'detached': not self.audit_retained,
                     'sha256': request['sha256'], 'bytes': request['bytes'], 'source_commit': request['commit'],
                     'app': str(journal / 'Lurker.app'), 'app_audit': str(journal / 'app-audit.json'),
                     'products': ['lurker', 'lurker-helper', 'lurker-desktop'],
                     'backends': ['apple', 'cryfs', 'cryptomator', 'gocryptfs', 'veracrypt']}
            exit_value = 0 if self.audit_valid else 1
        atomic_json(output, value)
        return {'status': 'completed', 'exit': exit_value, 'duration_ms': 1, 'argv': argv,
                'published_log': case.add_log(label, b'inert worker protocol control\n')}

    def run_case(self, runtimes=None):
        case = self.fixture.case('B04', host='macos')
        self.original_operation = case.operation
        state = {}
        with patch.object(case, 'operation', side_effect=lambda *args, **kwargs: self.execute(case, *args, **kwargs)):
            result = case.run(lambda item: build_macos(item, self.inputs, self.identity, self.root / 'cache', state, {},
                                                     {'macos-dmg': {'protocol_fixture': True}} if runtimes is None else runtimes))
        return case, result, state

    def test_only_a_completed_detached_audit_can_publish_the_candidate(self):
        case, result, state = self.run_case()
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(state['staged']['kind'], 'macos-dmg')
        self.assertEqual(sha256_file(state['staged']['archive']), result['artifact_sha256'])
        self.assertTrue(any(path.endswith('-staged.dmg') for path in result['evidence']))
        self.assertLessEqual(self.worker_calls[0][1]['timeout_seconds'], 2700)
        self.assertLessEqual(self.worker_calls[1][1]['timeout_seconds'], 2700)

    def test_unavailable_packaging_sdk_blocks_before_any_builder(self):
        _, result, state = self.run_case(runtimes={})
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertFalse(self.worker_calls)
        self.assertNotIn('staged', state)

    def test_failed_detached_audit_cannot_publish_an_artifact(self):
        self.audit_valid = False
        case, result, state = self.run_case()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'staged-manifest-valid')
        self.assertFalse(case.retained)
        self.assertNotIn('staged', state)
        self.assertFalse(list(case.result_root.rglob('*-staged.dmg')))

    def test_uncertain_attachment_or_changed_build_digest_retains_ownership(self):
        self.audit_valid, self.audit_retained = False, True
        case, result, state = self.run_case()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['cleanup'], 'unknown')
        self.assertTrue(case.retained)
        self.assertNotIn('staged', state)

    def test_changed_build_digest_stops_before_the_image_auditor(self):
        self.bad_digest = True
        case, result, state = self.run_case()
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'native-build-exit')
        self.assertEqual(len(self.worker_calls), 1)
        self.assertTrue(case.retained)
        self.assertNotIn('staged', state)
