import ast
import unittest

from lurker_lab.suites.packages.gentoo_program import AUDITOR_SOURCE
from packages import test_gentoo_database as database_fixtures
from packages import test_gentoo_package as bundle_fixtures
from packages.test_gentoo_metadata import COMMIT


class GentooProgramControls(unittest.TestCase):
    def test_fixed_source_uses_only_standard_library_imports_and_python_311_syntax(self):
        tree = ast.parse(AUDITOR_SOURCE, feature_version=(3, 11))
        allowed = {'datetime', 'hashlib', 'json', 'os', 'pathlib', 'platform', 'pwd', 're', 'shutil', 'stat', 'subprocess', 'tarfile', 'tempfile', 'time'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertTrue(all(value.name.split('.')[0] in allowed for value in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn(node.module.split('.')[0], allowed)

    def test_standalone_auditor_checks_complete_archives_without_importing_the_tool_package(self):
        fixture = bundle_fixtures.GentooBundleControls()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        program = {}
        exec(compile(AUDITOR_SOURCE, '<fixed-gentoo-auditor>', 'exec'), program)
        result = program['archive_inventory'](fixture.bundle(), fixture.files, '0.1.0', COMMIT, 'x86_64', '2.39')
        self.assertEqual(result['files'], fixture.files)
        self.assertEqual(result['metadata']['repository'], 'lurker-local')

    def test_standalone_registration_auditor_keeps_exact_scope_controls(self):
        program = {}
        exec(compile(AUDITOR_SOURCE, '<fixed-gentoo-auditor>', 'exec'), program)
        records, files, directories = database_fixtures.registration()
        result = program['inspect_database'](records, files, directories, '0.1.0', COMMIT, 'x86_64', '2.39')
        self.assertTrue(result['removal_scope_valid'])
        records['CONTENTS'] += b'dir /unrelated\n'
        with self.assertRaises(ValueError):
            program['inspect_database'](records, files, directories, '0.1.0', COMMIT, 'x86_64', '2.39')
