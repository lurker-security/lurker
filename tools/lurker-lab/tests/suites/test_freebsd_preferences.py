import json
import unittest

from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.directory_preferences import writable_freebsd_preferences_mount
from lurker_lab.suites.freebsd_preferences import BACKENDS, OPERATION, registered_mount_matches
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.qualification_scope import preferences_scope_keys
from lurker_lab.suites.worker import required_capabilities, required_tools


class FreeBSDPreferencesTests(unittest.TestCase):
    def test_only_writable_filesystems_for_the_assigned_engine_are_accepted(self):
        for backend, accepted in (('cryfs', {'fusefs', 'fusefs.cryfs'}), ('pefs', {'pefs'}), ('other', set())):
            for filesystem in {'fusefs', 'fusefs.cryfs', 'fusefs.other', 'pefs', 'ufs'}:
                with self.subTest(backend=backend, filesystem=filesystem):
                    mount = {'filesystem': filesystem, 'readonly': False}
                    self.assertEqual(writable_freebsd_preferences_mount(mount, backend), filesystem in accepted)
                    self.assertFalse(writable_freebsd_preferences_mount(mount | {'readonly': True}, backend))

    def test_profile_and_regression_select_identical_installed_r02_recipes(self):
        selections = []
        for suite in ('regression', 'freebsd-profile'):
            catalog, rows = development_catalog(['freebsd'], '1' * 64, supported_operations('freebsd'), suite=suite)
            selected = {row['key']: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'R02'}
            self.assertEqual(set(selected), set(preferences_scope_keys('freebsd')))
            self.assertEqual({recipe['parameters']['backend'] for recipe in selected.values()}, set(BACKENDS))
            for recipe in selected.values():
                self.assertEqual(recipe['operation'], OPERATION)
                self.assertEqual(required_tools(recipe), {'python', 'cc'})
                fuse = set() if recipe['parameters']['backend'] == 'pefs' else {'fuse.device-access'}
                self.assertEqual(required_capabilities(recipe), fuse)
                self.assertEqual(recipe['requires'][0].split('/')[:2], ['freebsd', 'B05'])
            selections.append(selected)
        self.assertEqual(*selections)

    def test_supported_session_record_forms_bind_the_original_native_mount(self):
        expected = {'source': 'lurker-directory-engine', 'mountpoint': '/owned/case/payload/mount',
                    'mount_id': 'fsid:0102030405060708', 'filesystem': 'fusefs'}
        native = {'source': expected['source'], 'target': expected['mountpoint'], 'filesystem': 'fusefs', 'fsid': list(range(1, 9))}
        text = f"{native['source']} on {native['target']} (fusefs, local)"
        self.assertTrue(registered_mount_matches(text, expected))
        self.assertTrue(registered_mount_matches('freebsd-fsid:' + json.dumps(native), expected))
        self.assertFalse(registered_mount_matches(text.replace('/mount', '/mount-alias'), expected))
        for change in ({'fsid': [0] * 8}, {'target': '/elsewhere'}, {'source': 'other-engine'}, {'filesystem': 'ufs'}):
            self.assertFalse(registered_mount_matches('freebsd-fsid:' + json.dumps(native | change), expected))
