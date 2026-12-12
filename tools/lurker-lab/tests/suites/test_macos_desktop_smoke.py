from datetime import timedelta
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes, sha256_file
from lurker_lab.suites import macos_desktop_smoke as desktop
from lurker_lab.suites.cases import Case
from lurker_lab.suites.commands import utc_now, utc_text
from lurker_lab.suites.desktop_recipe import desktop_smoke_recipe, macos_desktop_recipe
from test_schema import plan


class MacDesktopSmokeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        archive = self.root / 'tools.zip'
        archive.write_bytes(b'inert frozen tool archive')
        self.inputs = SimpleNamespace(source=self.root, environment={'PATH': '/usr/bin:/bin'},
                                      tools={'python': sys.executable}, tools_archive=archive,
                                      tools_sha256=sha256_file(archive))
        self.identity = SimpleNamespace(host_id='macos', system='Darwin', uid=501)
        self.observed = {'window': {'pid': 42, 'window': 100, 'width': 800, 'height': 700},
                         'process': {'pid': 42, 'signature': 'birth', 'signature_tz': 'UTC'},
                         'software_backend_requested': True, 'normal_close_sent': True, 'desktop_exit': 0,
                         'font_readability': 'unverified'}
        self.value = {'schema': 1, 'status': 'passed', 'cleanup': 'clean', 'reason': 'ok',
                      'retained': [], 'observations': self.observed}

        def admitted(case, state):
            case.artifact_sha256 = '2' * 64
            case.check('installed-artifact-match', True)
            case.check('installed-desktop-admitted', True)
            return {'binary': '/inert/lurker-desktop', 'sha256': '3' * 64}

        def capture(case, inputs, environment, label, *, cleanup=False):
            self.assertEqual(cleanup, label == 'storage-after')
            return None, {'valid': True, 'images': []}

        self.enterContext(patch.object(desktop, 'os', SimpleNamespace(getuid=lambda: 501, geteuid=lambda: 501)))
        self.enterContext(patch.object(desktop.platform, 'system', return_value='Darwin'))
        self.enterContext(patch.object(desktop, 'software_build', return_value=True))
        self.enterContext(patch.object(desktop, 'installed_desktop', side_effect=admitted))
        self.enterContext(patch.object(desktop, 'installed_package_unchanged',
                                       return_value={'admin_owned': True, 'bytes_match': True}))
        self.capture = self.enterContext(patch.object(desktop, 'capture_state', side_effect=capture))
        self.assign_recipe(desktop_smoke_recipe('macos'))

    def assign_recipe(self, recipe):
        row = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
        row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                   assertions=[item['id'] for item in recipe['assertions']])
        frozen = plan()
        now = utc_now()
        frozen.update(hosts=['macos'], plan=[row], created=utc_text(now), deadline=utc_text(now + timedelta(minutes=5)))
        variant = recipe['key'].rsplit('/', 1)[-1]
        self.case = Case(frozen, row, recipe, '1' * 64, self.root / f'results-{variant}', self.root / f'work-{variant}')

        def operation(label, argv, cwd, environment, **kwargs):
            self.assertEqual(label, 'desktop-run')
            atomic_json(Path(argv[-1]) / 'result.json', self.value)
            return {'status': 'completed', 'exit': {'passed': 0, 'failed': 1, 'blocked': 2}[self.value['status']],
                    'duration_ms': 1, 'published_log': None}

        self.enterContext(patch.object(self.case, 'operation', side_effect=operation))

    def run_case(self):
        return self.case.run(lambda current: desktop.desktop_smoke(current, self.inputs, self.identity, {}))

    def test_pass_records_installed_package_window_and_final_storage(self):
        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual([step['id'] for step in result['steps']], self.case.planned['assertions'])
        self.assertEqual(self.capture.call_count, 2)

    def test_missing_accessibility_blocks_with_specific_evidence(self):
        self.value.update(status='blocked', reason='accessibility-approval-unavailable',
                          observations={'font_readability': 'unverified'})
        result = self.run_case()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'display', 'clean'))
        self.assertEqual(self.capture.call_count, 1)

    def test_unclosed_process_retains_the_case_without_further_native_queries(self):
        self.value.update(status='failed', cleanup='retained', retained=[self.observed['process']])
        self.observed.update(normal_close_sent=False, desktop_exit=None)
        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'retained'))
        self.assertEqual(result['steps'][-1]['id'], 'normal-close-sent')
        self.assertEqual(self.case.retained[0]['pid'], 42)
        self.assertEqual(self.capture.call_count, 1)

    def select_full_startup(self):
        self.assign_recipe(macos_desktop_recipe('macos', startup_text=True))
        self.enterContext(patch.object(desktop, 'build_capture_probe',
                                       return_value={'source_sha256': 'a'*64, 'binary_sha256': 'b'*64}))
        self.observed['font_readability'] = 'readable'
        self.observed['startup_text'] = {'status': 'readable', 'readable': True, 'frame_sha256': 'c'*64,
                                         'frame': {'pid': 42, 'window': 100, 'points_width': 800, 'points_height': 700,
                                                   'sha256': 'c'*64},
                                         'shape_matches': {'heading': True, 'description': True}}

    def test_full_startup_requires_and_records_the_valid_frame_for_its_window(self):
        self.select_full_startup()
        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))
        self.assertEqual([step['id'] for step in result['steps']], self.case.planned['assertions'])

    def test_full_startup_reports_failed_text_and_keeps_cleanup(self):
        self.select_full_startup()
        self.value.update(status='failed', reason='startup-text-unreadable')
        self.observed['font_readability'] = 'unreadable'
        self.observed['startup_text'] |= {'status': 'unreadable', 'readable': False}
        result = self.run_case()
        self.assertEqual((result['status'], result['cleanup']), ('FAIL', 'clean'))
        self.assertEqual(result['steps'][-1]['id'], 'startup-text-readable')

    def test_full_startup_blocks_on_missing_reference_after_a_verified_close(self):
        self.select_full_startup()
        self.value.update(status='blocked', reason='startup-reference-geometry-unavailable')
        self.observed['font_readability'] = 'unverified'
        self.observed['startup_text'] = {'status': 'reference-unavailable'}
        result = self.run_case()
        self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'clean'))
        self.assertEqual(self.capture.call_count, 2)
