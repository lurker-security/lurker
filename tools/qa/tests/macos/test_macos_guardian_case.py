import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.suites.macos.macos_guardian_case import GUARDIAN_QUERY, MacGuardianLifecycle, macos_guardian_recipe


class MacGuardianCaseControls(unittest.TestCase):
    def test_live_guardian_diagnostics_do_not_enter_its_binary_frame(self):
        child = ('import sys;sys.stderr.write("GUARDIAN_CLIENT live_reply state=2 error=0\\n");'
                 'sys.stdout.buffer.write(bytes(range(256))*2)')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', GUARDIAN_QUERY,
                                 sys.executable, '-I', '-S', '-B', '-c', child], capture_output=True, check=True)
        record = json.loads(result.stdout)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(base64.b64decode(record['frame'], validate=True), bytes(range(256)) * 2)
        self.assertEqual(record['diagnostic'], 'GUARDIAN_CLIENT live_reply state=2 error=0\n')

    def test_m02_routes_require_fresh_regular_files_and_keep_negative_scope_visible(self):
        for filesystem, minimum in (('btrfs', 2049), ('xfs', 513)):
            with self.subTest(filesystem=filesystem):
                positive = macos_guardian_recipe(filesystem)
                refusal = macos_guardian_recipe(filesystem, negative=True)
                self.assertEqual(positive['key'].split('/')[2:6], ['veracrypt', filesystem, 'inner', 'file'])
                self.assertGreaterEqual(positive['parameters']['image_mib'], minimum)
                self.assertEqual(positive['requires'][0].split('/')[1], 'B05')
                self.assertEqual(refusal['key'].split('/')[-1], 'apple-refusal')
                self.assertEqual(positive['assertions'][:-1], refusal['assertions'][:len(positive['assertions'])-1])
                self.assertTrue(refusal['parameters']['negative'])

    def test_apple_creation_requires_the_route_diagnostic_no_publication_and_unchanged_vault(self):
        for fs in ('btrfs', 'xfs'):
            for fault, failed in [('none', None), ('diagnostic', 'apple-route-refused'), ('exit', 'apple-create-exit'),
                                  ('target', 'apple-publication-absent'), ('stage', 'apple-publication-absent'),
                                  ('attachment', 'apple-resources-absent'), ('changed', 'original-ciphertext-unchanged')]:
                with self.subTest(filesystem=fs, fault=fault):
                    work = Path(self.enterContext(tempfile.TemporaryDirectory()))
                    lifecycle = object.__new__(MacGuardianLifecycle)
                    lifecycle.source, lifecycle.filesystem = work / 'vault.hc', fs
                    lifecycle.binary, lifecycle.environment, lifecycle.inputs = '/installed/lurker', {}, Mock()
                    lifecycle.case = case = Mock(work=work, recipe=macos_guardian_recipe(fs, True))
                    lifecycle.detached = Mock(return_value=fault != 'attachment')
                    lifecycle.closed_ciphertext = Mock(side_effect=['original', 'different' if fault == 'changed' else 'original'])

                    def private(label, argv, *args, **kwargs):
                        self.assertEqual(label, 'apple-create')
                        self.assertEqual(argv[1:-1], ['create', '--method', 'apple', '--filesystem', fs, str(work / 'apple.dmg')])
                        if fault == 'target':
                            (work / 'apple.dmg').symlink_to('absent')
                        if fault == 'stage':
                            (work / '.lurker-stage').mkdir()
                        return dict(protocol_valid=True, status='completed', argv=argv, exit=0 if fault == 'exit' else 1,
                                    duration_ms=0, published_log=None, diagnostics={'ineligible': fault != 'diagnostic'})

                    case.private_operation.side_effect = private
                    lifecycle.refuse_apple()
                    expected = case.recipe['assertions'][-7:-1]
                    observed = [(call.args[0], call.args[1]) for call in case.check.call_args_list]
                    self.assertEqual([name for name, _ in observed], [item['id'] for item in expected])
                    self.assertEqual([name for (name, value), item in zip(observed, expected) if value != item['expected']],
                                     [] if failed is None else [failed])

    def test_cleanup_does_not_close_an_unidentified_native_provider(self):
        lifecycle = object.__new__(MacGuardianLifecycle)
        lifecycle.case = SimpleNamespace(retained=[])
        lifecycle.baseline_mounts = []
        lifecycle.volume = {'provider': '/assigned/native-volume'}
        lifecycle.detached = Mock(return_value=False)
        lifecycle.observe = Mock(return_value={'provider': '/foreign/native-volume'})
        lifecycle.native = Mock()
        self.assertFalse(lifecycle.cleanup()['clean'])
        lifecycle.native.assert_not_called()

    def test_normal_close_uses_the_case_mountpoint(self):
        lifecycle = object.__new__(MacGuardianLifecycle)
        lifecycle.binary, lifecycle.backend = '/case/installed/lurker', 'veracrypt'
        lifecycle.source = Path('/case/vault.hc')
        lifecycle.mountpoint = '/case/payload/mount'
        self.assertEqual(lifecycle.close_arguments(), ['/case/installed/lurker', 'unmount', '--method',
                                                       'veracrypt', '/case/payload/mount'])
