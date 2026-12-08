import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.assertions import validate_expected
from lurker_lab.suites.catalog import BITCOIN, key_for, pilot_recipes
from lurker_lab.suites.file_truncated_recipe import DIAGNOSTICS, TRUNCATIONS, file_truncated_recipe
from lurker_lab.suites.schema import case_key


class FileTruncatedRecipeControls(unittest.TestCase):
    def test_each_backend_has_its_own_key_and_native_installation_dependency(self):
        for host in HOST_IDS:
            keys = set()
            for backend in DIAGNOSTICS:
                recipe = file_truncated_recipe(host, backend)
                parts = case_key(recipe['key'])
                self.assertEqual(parts[2], backend)
                self.assertEqual(parts[5:9], ['file', 'login-user', 'cli', 'passphrase'])
                self.assertEqual(parts[-1], 'negative-policy-blocked' if host == 'macos' else 'default')
                self.assertEqual(recipe['requires'], [key_for(host, 'B05')])
                identifiers = [item['id'] for item in recipe['assertions']]
                self.assertEqual(len(identifiers), len(set(identifiers)))
                for item in recipe['assertions']:
                    validate_expected(item['comparison'], item['expected'])
                self.assertEqual('cms-provider-match' in identifiers, backend == 'openssl')
                keys.add(recipe['key'])
            self.assertEqual(len(keys), 3)

    def test_baseline_and_all_three_truncation_failures_are_required(self):
        for backend in DIAGNOSTICS:
            recipe = file_truncated_recipe('debian', backend)
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertIn('baseline-restored-byte-match', identifiers)
            self.assertEqual(recipe['parameters']['truncations'], list(TRUNCATIONS))
            for name in TRUNCATIONS:
                self.assertEqual(recipe['parameters']['private_diagnostics'][name + '-decrypt'], DIAGNOSTICS[backend])
                for suffix in ('diagnostic', 'destination-absent', 'staging-absent', 'inputs-unchanged'):
                    self.assertIn(name + '-' + suffix, identifiers)
            self.assertEqual(recipe['parameters']['gpg_invocations'], 5)
            self.assertEqual(recipe['parameters']['openssl_queries']['version'], 5)

    def test_mac_freezes_an_explicit_negative_policy_block_without_omitting_coverage(self):
        recipe = file_truncated_recipe('macos', 'age')
        self.assertFalse(recipe['parameters']['negative_tests_permitted'])
        self.assertEqual(recipe['parameters']['truncations'], list(TRUNCATIONS))
        self.assertIn('last-byte-destination-absent', [item['id'] for item in recipe['assertions']])

    def test_input_and_diagnostics_cannot_mutate_other_cases_or_expand_the_pilot(self):
        first = file_truncated_recipe('debian', 'gnupg')
        first['parameters']['input']['sha256'] = '0'*64
        first['parameters']['truncations'].clear()
        first['parameters']['private_diagnostics']['half-decrypt']['operation'] = 'changed'
        second = file_truncated_recipe('debian', 'gnupg')
        self.assertEqual(second['parameters']['input'], BITCOIN)
        self.assertEqual(second['parameters']['truncations'], list(TRUNCATIONS))
        self.assertEqual(second['parameters']['private_diagnostics']['half-decrypt'], DIAGNOSTICS['gnupg'])
        self.assertEqual(len(pilot_recipes('debian', '1'*64)), 8)

    def test_unknown_profiles_and_implicit_backend_are_rejected(self):
        for host, backend in (('unknown', 'age'), ('debian', 'unknown')):
            with self.assertRaisesRegex(ValueError, 'unknown native'):
                file_truncated_recipe(host, backend)
        with self.assertRaisesRegex(ValueError, 'independent file backend'):
            key_for('debian', 'E10')
