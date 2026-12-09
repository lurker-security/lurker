import hashlib
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.catalog import LINUX
from lurker_lab.suites.desktop_storage_recipe import desktop_storage_recipe
from lurker_lab.suites.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.mounted_payload import payload_actions
from lurker_lab.suites.schema import case_key
import test_storage_fixture_case as fixture_controls


class DesktopStorageRecipeControls(unittest.TestCase):
    def test_native_case_requires_install_and_each_payload_phase_between_gui_open_and_close(self):
        for host in LINUX:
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
        for host in set(HOST_IDS) - LINUX:
            with self.assertRaises(ValueError):
                desktop_storage_recipe(host)

    def test_fixture_admission_binds_the_complete_desktop_recipe_and_original_lock(self):
        from lurker_lab.suites.storage_fixture_case import LinuxStorageFixture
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
