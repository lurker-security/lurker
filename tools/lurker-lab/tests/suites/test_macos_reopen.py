from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.suites.macos_image_recipe import macos_image_recipe
from lurker_lab.suites.macos_reopen import MacReopenLifecycle, macos_reopen_recipe
from lurker_lab.suites.payload_spec import storage_sources


class MacExtraReopenControls(unittest.TestCase):
    def test_frozen_case_depends_on_matching_m01_and_uses_all_pinned_sources(self):
        for backend in ('apple', 'apfs'):
            with self.subTest(backend=backend):
                recipe = macos_reopen_recipe(backend)
                self.assertEqual(recipe['requires'], [macos_image_recipe(backend)['key']])
                self.assertEqual(recipe['parameters']['inputs'], storage_sources())
                self.assertNotIn('payload_sha256', recipe['parameters'])
                identifiers = [check['id'] for check in recipe['assertions']]
                self.assertLess(identifiers.index('verify-detached'), identifiers.index('extra-terminal-protocol'))
                self.assertLess(identifiers.index('extra-payload-matches'), identifiers.index('extra-close-exit'))
                self.assertEqual(identifiers[-2:], ['final-boot-matched', 'cleanup-complete'])

    def test_additional_reopen_verifies_the_final_payload_and_boot_after_a_close(self):
        lifecycle = object.__new__(MacReopenLifecycle)
        lifecycle.case = Mock()
        lifecycle.identity = SimpleNamespace(boot='{ sec = 123456, usec = 456 } fixture')
        lifecycle.source, lifecycle.mountpoint = '/case/payload/vault.dmg', '/case/payload/mount'
        lifecycle.create_image = Mock(return_value='known-volume')
        lifecycle.boot = Mock(side_effect=[(123456, 456), (123456, 456)])
        lifecycle.terminal = Mock()
        lifecycle.observe = Mock(side_effect=[{'uuid': 'known-volume', 'volume': f'disk{n}s1'} for n in range(4)])
        lifecycle.payload = Mock()
        lifecycle.close = Mock()
        lifecycle.detached = Mock(return_value=True)
        lifecycle.exercise(b'private test credentials')
        self.assertEqual([item.args for item in lifecycle.payload.call_args_list],
                         [('initial', 'write'), ('append', 'append'), ('verify', 'verify'), ('extra', 'verify')])
        self.assertEqual([item.args[0] for item in lifecycle.close.call_args_list],
                         ['initial-close', 'append-close', 'verify-close', 'extra-close'])
        self.assertEqual([item.args[0] for item in lifecycle.boot.call_args_list], ['boot-before', 'boot-after'])
        lifecycle.case.check.assert_any_call('extra-volume-identified', True)
        lifecycle.case.check.assert_called_with('final-boot-matched', True)
