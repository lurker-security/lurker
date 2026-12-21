import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.planning.catalog import BITCOIN, key_for
from lurker_lab.suites.file_crypto.file_output_recipe import EXISTS, SAME_INPUT, REFUSALS, file_output_recipe
from lurker_lab.suites.schema import case_key


class FileOutputRecipeControls(unittest.TestCase):
    def test_three_independent_backend_keys_keep_native_installation_admission(self):
        for host in HOST_IDS:
            keys = set()
            for backend in ('age', 'gnupg', 'openssl'):
                recipe = file_output_recipe(host, backend)
                parts = case_key(recipe['key'])
                self.assertEqual(parts[2], backend)
                self.assertEqual(parts[5:9], ['file', 'login-user', 'cli', 'passphrase'])
                self.assertEqual(parts[-1], 'default')
                self.assertEqual(recipe['requires'], [key_for(host, 'B05')])
                keys.add(recipe['key'])
                identifiers = [item['id'] for item in recipe['assertions']]
                self.assertEqual(len(set(identifiers)), len(identifiers))
                for item in recipe['assertions']:
                    validate_expected(item['comparison'], item['expected'])
                self.assertEqual('cms-provider-match' in identifiers, backend == 'openssl')
            self.assertEqual(len(keys), 3)

    def test_vm_checks_both_directions_and_each_nonregular_or_input_alias(self):
        recipe = file_output_recipe('debian', 'age')
        identifiers = [item['id'] for item in recipe['assertions']]
        self.assertEqual(recipe['parameters']['refusals'], list(REFUSALS))
        for action in ('encrypt', 'decrypt'):
            for kind in REFUSALS:
                prefix = action + '-refuse-' + kind
                diagnostic = recipe['parameters']['private_diagnostics'][prefix]['refusal']
                self.assertEqual(diagnostic, SAME_INPUT if kind in {'same', 'hardlink', 'symlink-input'} else EXISTS)
                for suffix in ('objects-unchanged', 'backend-unused', 'staging-absent'):
                    self.assertIn(prefix + '-' + suffix, identifiers)
            for suffix in ('distinct-private-inode', 'original-inode-preserved', 'bytes-match', 'source-unchanged'):
                self.assertIn(action + '-force-' + suffix, identifiers)

    def test_mac_freezes_all_sixteen_refusals_for_every_backend(self):
        for backend in ('age', 'gnupg', 'openssl'):
            recipe = file_output_recipe('macos', backend)
            kinds = ['existing', 'same', 'hardlink', 'symlink-input', 'symlink-other', 'dangling', 'directory', 'fifo']
            self.assertEqual(recipe['parameters']['refusals'], kinds)
            expected = {f'{action}-refuse-{kind}' for action in ('encrypt', 'decrypt') for kind in kinds}
            expected.update({'encrypt-prompt-order', 'decrypt-prompt-order'})
            if backend == 'openssl':
                expected.add('encrypt-force')
            self.assertEqual(set(recipe['parameters']['private_diagnostics']), expected)
            self.assertEqual(recipe['assertions'][-2]['id'], 'refuse-before-prompt')
            self.assertIn('decrypt-force-bytes-match', [item['id'] for item in recipe['assertions']])

    def test_recipe_data_is_private_to_each_variant(self):
        first = file_output_recipe('debian', 'gnupg')
        first['parameters']['input']['sha256'] = '0' * 64
        first['parameters']['refusals'].clear()
        first['parameters']['openssl_queries']['version'] = 0
        second = file_output_recipe('debian', 'openssl')
        self.assertEqual(second['parameters']['input'], BITCOIN)
        self.assertEqual(second['parameters']['refusals'], list(REFUSALS))
        self.assertEqual(second['parameters']['openssl_queries']['version'], 2)

    def test_unknown_host_backend_or_implicit_variant_is_refused(self):
        for host, backend in (('unknown', 'age'), ('debian', 'unknown')):
            with self.assertRaisesRegex(ValueError, 'unknown native'):
                file_output_recipe(host, backend)
        with self.assertRaisesRegex(ValueError, 'independent file backend'):
            key_for('debian', 'E09')
        with self.assertRaisesRegex(ValueError, 'does not select'):
            key_for('debian', 'E01', backend='age')
