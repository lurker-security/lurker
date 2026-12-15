import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.planning.catalog import BITCOIN, key_for, pilot_recipes, qualification_catalog
from lurker_lab.suites.file_crypto.file_dependencies_recipe import FILE_DEPENDENCY_FACTS, file_dependencies_recipe
from lurker_lab.suites.file_crypto.isolation_commands import DEPENDENCY_DIAGNOSTICS
from lurker_lab.suites.schema import case_key


class FileDependencyRecipeControls(unittest.TestCase):
    def test_every_host_has_two_independent_variants_with_native_installation_admission(self):
        for host in HOST_IDS:
            keys = set()
            for missing in ('gnupg', 'openssl'):
                recipe = file_dependencies_recipe(host, missing)
                parts = case_key(recipe['key'])
                self.assertEqual(parts[2], missing)
                self.assertEqual(parts[5:9], ['file', 'login-user' if host == 'macos' else 'mixed', 'cli', 'passphrase'])
                self.assertEqual(recipe['requires'], [key_for(host, 'B05')])
                self.assertEqual(recipe['parameters']['retained_backend'], 'openssl' if missing == 'gnupg' else 'gnupg')
                self.assertEqual(recipe['parameters']['dependency_diagnostic'], DEPENDENCY_DIAGNOSTICS[missing])
                keys.add(recipe['key'])
            self.assertEqual(len(keys), 2)

    def test_commands_public_restore_and_cleanup_are_all_required(self):
        recipe = file_dependencies_recipe('debian', 'gnupg')
        identifiers = [item['id'] for item in recipe['assertions']]
        self.assertEqual(len(identifiers), 27)
        self.assertEqual(len(identifiers), len(set(identifiers)))
        for name in ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'):
            self.assertIn(name+'-terminal-protocol', identifiers)
            self.assertIn(name+'-exit', identifiers)
        self.assertTrue(set(FILE_DEPENDENCY_FACTS) <= set(identifiers))
        self.assertEqual(identifiers[-2:], ['installed-source-unchanged', 'cleanup-complete'])
        for item in recipe['assertions']:
            validate_expected(item['comparison'], item['expected'])

    def test_mac_freezes_a_process_sandbox_and_requires_all_file_facts(self):
        for missing in DEPENDENCY_DIAGNOSTICS:
            recipe = file_dependencies_recipe('macos', missing)
            self.assertTrue(recipe['parameters']['negative_tests_permitted'])
            self.assertEqual(case_key(recipe['key'])[-1], 'missing-dependency')
            self.assertEqual(recipe['parameters']['io_profile'], 'macos-sandbox')
            self.assertNotIn('root_schema', recipe['parameters'])
            self.assertTrue(set(FILE_DEPENDENCY_FACTS) <= {item['id'] for item in recipe['assertions']})
            self.assertEqual(len(recipe['assertions']), 27)

    def test_mutation_cannot_change_other_cases_pilot_or_qualification(self):
        recipe = file_dependencies_recipe('debian', 'gnupg')
        recipe['parameters']['input']['sha256'] = '0'*64
        self.assertEqual(file_dependencies_recipe('debian', 'gnupg')['parameters']['input'], BITCOIN)
        self.assertEqual(len(pilot_recipes('debian', '1'*64)), 8)
        catalog, rows = qualification_catalog()
        [row] = [row for row in rows if row['key'] == recipe['key']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], file_dependencies_recipe('debian', 'gnupg'))

    def test_unknown_host_or_missing_backend_and_implicit_selection_refuse(self):
        for host, backend in (('unknown','gnupg'), ('debian','age'), ('debian',None)):
            with self.assertRaises(ValueError):
                file_dependencies_recipe(host,backend)
        with self.assertRaisesRegex(ValueError, 'missing optional file backend'):
            key_for('debian','E11')
