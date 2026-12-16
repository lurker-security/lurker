import hashlib
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.desktop.desktop_storage_recipe import desktop_handoff_recipe, desktop_storage_recipe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.schema import case_key
from storage import test_storage_fixture_case as fixture_controls


class DesktopStorageRecipeControls(unittest.TestCase):
    def test_native_case_requires_install_and_each_payload_phase_between_gui_open_and_close(self):
        for host in HOST_IDS:
            recipe = desktop_storage_recipe(host)
            self.assertEqual(case_key(recipe['key'])[7], 'desktop')
            self.assertEqual(recipe['requires'][0].split('/')[:2], [host, 'B05'])
            ids = [step['id'] for step in recipe['assertions']]
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual(ids[ids.index('helper-processes-closed') + 1], 'private-home-unchanged')
            for phase in ('write', 'append', 'verify'):
                start, end = ids.index('open-' + phase + '-volume-list-updated'), ids.index('close-' + phase + '-input-completed')
                expected = ['payload-' + phase + '-' + action for action in payload_actions(phase)]
                expected += ['payload-' + phase + '-source-chain-stable']
                if phase == 'write':
                    expected += ['namespace-' + action for action in NAMESPACE_ACTIONS] + ['namespace-source-chain-stable']
                self.assertEqual(ids[start+1:end], expected)
            self.assertEqual(recipe['parameters']['profile']['logical_image_bytes'], 536870912)

    def test_mac_native_privilege_controls_and_helper_observation(self):
        for recipe in (desktop_storage_recipe('macos'), desktop_handoff_recipe('macos')):
            self.assertEqual(case_key(recipe['key'])[2:7], ['apple', 'apfs', 'container', 'file', 'login-user'])
            self.assertEqual(recipe['parameters']['display'], 'macos-console')
            self.assertIn('pid-coregraphics', recipe['parameters']['input_channel'])
            self.assertIn('eslogger', recipe['parameters']['helper_observation'])
            ids = [step['id'] for step in recipe['assertions']]
            self.assertNotIn('display-observer-compiled', ids)
            self.assertLess(ids.index('display-input-approved'), ids.index('source-parent-admitted'))

    def test_fixture_admission_binds_the_complete_desktop_recipe_and_original_lock(self):
        from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture
        control = fixture_controls.StorageFixtureCaseControls()
        control.setUp()
        try:
            recipe = desktop_storage_recipe('debian')
            control.case.recipe, control.case.planned = recipe, {'key': recipe['key']}
            fixture = LinuxStorageFixture(control.case, control.fixture.inputs, control.identity, {}, control.owner)
            expected = hashlib.sha256(('1'*64 + '/' + recipe['key']).encode()).hexdigest()[:32]
            self.assertEqual(fixture.transaction, expected)
            recipe['parameters']['frontend'] = 'cli'
            with self.assertRaises(ValueError):
                LinuxStorageFixture(control.case, control.fixture.inputs, control.identity, {}, control.owner)
        finally:
            control.doCleanups()

    def test_handoff_checks_cli_and_desktop_in_order_on_each_supported_host(self):
        for host in HOST_IDS:
            recipe = desktop_handoff_recipe(host)
            self.assertEqual(case_key(recipe['key'])[7], 'cli-desktop-cli')
            self.assertEqual(recipe['requires'][0].split('/')[:2], [host, 'B05'])
            ids = [step['id'] for step in recipe['assertions']]
            self.assertEqual(len(ids), len(set(ids)))
            boundaries = ('close-write-native-resources-released', 'open-append-input-completed',
                          'payload-append-source-chain-stable', 'close-append-native-resources-released',
                          'helper-executions-proven', 'frontend-handoff-bound', 'open-verify-installed-source-match',
                          'payload-verify-source-chain-stable', 'close-verify-native-resources-released', 'cleanup-complete')
            self.assertEqual([name for name in ids if name in boundaries], list(boundaries))
            self.assertNotIn('create-input-completed', ids)
            if host == 'freebsd':
                self.assertEqual(case_key(recipe['key'])[2:4], ['geli', 'ufs2'])
                self.assertEqual(recipe['parameters']['helper_observation'], 'exact-installed-path-ktrace-desktop-open-close')
