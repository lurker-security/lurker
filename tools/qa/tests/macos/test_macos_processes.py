import ast
import inspect
import unittest

from lurker_lab.suites.macos.macos_processes import app_references


class MacAppReferenceControls(unittest.TestCase):
    prefix = '/opt/srv/build/lurker/protected/macos-apps/owned-control'

    def observation(self, data, exit_value=0, stderr=''):
        return {'exit': exit_value, 'stdout': data, 'stderr': stderr}

    def test_executables_mappings_and_data_fds_hold_the_same_owned_prefix(self):
        data = ('p400\0\nftxt\0n' + self.prefix + '/Lurker.app/Contents/MacOS/lurker\0\n'
                'fmem\0n/System/Volumes/Data' + self.prefix + '/Lurker.app/Contents/Frameworks/libengine.dylib\0\n'
                'p401\0\nf3\0n' + self.prefix + '/resource\0\n')
        self.assertEqual(app_references(self.observation(data), self.prefix), [400, 401])
        # Apple's lsof can return 1 with valid matching file fields. Presence
        # must still hold the namespace; it must never become an absent result.
        self.assertEqual(app_references(self.observation(data, 1), self.prefix), [400, 401])
        self.assertEqual(app_references(self.observation('', 1), self.prefix), [])

    def test_missing_fields_unrelated_names_diagnostics_and_truncation_are_not_absence(self):
        for data in ('', 'p400\0\nftxt\0', 'p400\0\nn' + self.prefix + '/unbound\0\n',
                     'p400\0\nftxt\0n/other/app\0\n', 'p400\0\nftxt\0n' + self.prefix + '/file\0',
                     'p400\0\nftxt\0n' + self.prefix + '/file\0cunexpected\0\n'):
            with self.assertRaises(ValueError):
                app_references(self.observation(data), self.prefix)
        for observed in (self.observation('', 1, 'permission denied'), self.observation('p400\0\n', 1), self.observation('', 2)):
            with self.assertRaises(ValueError):
                app_references(observed, self.prefix)

    def test_native_parser_remains_python39_compatible(self):
        ast.parse(inspect.getsource(app_references), feature_version=(3, 9))
