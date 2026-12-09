from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.suites.macos_guardian_case import MacGuardianLifecycle, macos_guardian_recipe


class MacGuardianCaseControls(unittest.TestCase):
    def test_m02_routes_require_fresh_regular_files_and_keep_negative_scope_visible(self):
        for filesystem, minimum in (('btrfs', 2049), ('xfs', 513)):
            with self.subTest(filesystem=filesystem):
                positive = macos_guardian_recipe(filesystem)
                refusal = macos_guardian_recipe(filesystem, negative=True)
                self.assertEqual(positive['key'].split('/')[2:6], ['veracrypt', filesystem, 'inner', 'file'])
                self.assertGreaterEqual(positive['parameters']['image_mib'], minimum)
                self.assertEqual(positive['requires'][0].split('/')[1], 'B05')
                self.assertEqual(refusal['key'].split('/')[-1], 'negative-policy-blocked')
                self.assertTrue(refusal['parameters']['negative'])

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
        self.assertEqual(lifecycle.close_arguments(), ['/case/installed/lurker', 'unmount', '--type',
                                                       'veracrypt', '/case/payload/mount'])
