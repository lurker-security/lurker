import unittest
from types import SimpleNamespace

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.planning.catalog import BITCOIN, PILOT_IDS, pilot_recipes, qualification_catalog
from lurker_lab.suites.file_crypto.file_catalog import CLASSICAL_DIAGNOSTIC, GPG_PROFILE, GPG_WRONG_PASSPHRASE, age_recipient_recipe, gpg_passphrase_recipe, gpg_recipient_recipe, gpg_mixed_recipe
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.file_crypto.file_catalog import require_file_recipe
from lurker_lab.suites.file_crypto.file_catalog import CMS_CERTIFICATE_LABELS, CMS_KEY_LENGTH_DIAGNOSTIC, CMS_WRONG_PASSPHRASE, cms_mixed_recipe, cms_recipient_recipe, cms_shared_recipe


class FileCatalogTests(unittest.TestCase):
    def test_mac_package_plans_use_the_complete_frontend_and_file_checks(self):
        from lurker_lab.suites.planning.execution_order import execution_order
        from lurker_lab.suites.planning.permissions import required_permissions
        from lurker_lab.suites.planning.qa_catalog import assigned_catalog
        from lurker_lab.suites.worker import required_capabilities

        identifiers = ["S01", "S02", "S08", *(f"E0{number}" for number in range(1, 10))]
        for suites in (["all"], ["frontend", "file"]):
            catalog, rows = assigned_catalog({"macos": {}, "freebsd": {}}, {"cases": identifiers, "suites": suites})
            recipes = {row["key"]: catalog["recipes"][row["recipe_sha256"]] for row in rows}
            ordered = execution_order([row for row in rows if row["host"] == "macos"], catalog["recipes"])
            self.assertCountEqual([row["id"] for row in ordered], ["B05", *identifiers, "E09", "E09", "B06"])
            self.assertEqual([row["id"] for row in ordered[-4:]], ["E09", "E09", "E09", "B06"])
            for row in ordered:
                if row["id"] not in identifiers:
                    continue
                with self.subTest(suites=suites, key=row["key"]):
                    mac = recipes[row["key"]]
                    other = recipes[row["key"].replace("macos/", "freebsd/", 1)]
                    self.assertEqual(mac["assertions"], other["assertions"])
                    self.assertEqual(mac["operation"], other["operation"])
                    self.assertEqual(required_capabilities(mac), required_capabilities(other))
                    self.assertEqual(list(required_permissions(mac)), [])
                    self.assertNotIn("happy_only", mac["parameters"])
                    if row["id"] == "S02":
                        self.assertEqual(mac["parameters"]["system"], "Darwin")
                        self.assertEqual(mac["parameters"]["invalid_request_policy"], "required")
                    else:
                        self.assertEqual(mac["parameters"], other["parameters"])

    def test_mixed_cms_requires_eight_restorations_and_wrong_passphrase_refusal(self):
        for host in HOST_IDS:
            recipe = cms_mixed_recipe(host)
            parts = case_key(recipe['key'])
            self.assertEqual((parts[2], parts[5:9]), ('openssl', ['file', 'login-user', 'cli', 'certificates-and-shared']))
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for name in ('alice', 'bob', 'key', 'passphrase'):
                for suffix in ('restored-byte-match', 'reference-proof', 'reference-byte-match'):
                    self.assertIn(name + '-' + suffix, identifiers)
            self.assertEqual(recipe['parameters']['password_profile']['iterations'], 1400000)
            self.assertEqual(parts[-1], 'default')
            self.assertIn('wrong-decrypt-exit', identifiers)
            self.assertIn('private-staging-absent', identifiers)
            self.assertEqual(recipe['parameters']['private_diagnostics']['wrong-decrypt'], CMS_WRONG_PASSPHRASE)
            self.assertEqual(recipe['parameters']['openssl_queries'], {'version': 6, 'modules-directory': 4,
                             'certificate-decrypt': 2, 'private-key-decrypt': 0, 'other': 0})
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            cms_mixed_recipe('unknown')

    def test_cms_recipient_recipe_requires_rsa_and_ec_with_four_separate_restorations(self):
        for host in HOST_IDS:
            recipe = cms_recipient_recipe(host)
            parts = case_key(recipe['key'])
            self.assertEqual((parts[2], parts[5:9]), ('openssl', ['file', 'login-user', 'cli', 'certificates']))
            self.assertEqual(parts[-1], 'default')
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for label in CMS_CERTIFICATE_LABELS:
                self.assertIn(label + '-terminal-protocol', identifiers)
                self.assertIn(label + '-exit', identifiers)
            for person in ('alice', 'bob'):
                self.assertIn(person + '-restored-byte-match', identifiers)
                self.assertIn(person + '-reference-proof', identifiers)
                self.assertIn(person + '-reference-byte-match', identifiers)
            self.assertEqual(set(recipe['parameters']['certificate_profiles']), {'rsa', 'ecdh'})
            self.assertEqual(recipe['parameters']['certificate_profiles']['rsa']['hash'], '2.16.840.1.101.3.4.2.1')
            self.assertEqual(recipe['parameters']['openssl_queries'], {'version': 3, 'modules-directory': 1,
                             'certificate-decrypt': 1, 'private-key-decrypt': 1, 'other': 0})
            self.assertEqual(identifiers[-4:], ['cms-invocations-bound', 'reference-tools-bound', 'source-unchanged', 'cleanup-complete'])
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])
        first = cms_recipient_recipe('debian')
        first['parameters']['certificate_profiles']['rsa']['wrapped_key_bytes'] = 0
        self.assertEqual(cms_recipient_recipe('debian')['parameters']['certificate_profiles']['rsa']['wrapped_key_bytes'], 256)
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            cms_recipient_recipe('unknown')

    def test_cms_shared_recipe_separates_three_envelopes_and_checks_both_key_representations(self):
        for host in HOST_IDS:
            recipe = cms_shared_recipe(host)
            parts = case_key(recipe['key'])
            self.assertEqual(parts[2], 'openssl')
            self.assertEqual(parts[5:9], ['file', 'login-user', 'cli', 'passphrase-and-shared-key'])
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for run in ('passphrase', 'raw-key', 'hex-key'):
                self.assertIn(run + '-cms-profile', identifiers)
                self.assertIn(run + '-reference-proof', identifiers)
            for run in ('raw-key', 'hex-key'):
                for credential in ('raw', 'hex'):
                    self.assertIn(run + '-' + credential + '-restored-byte-match', identifiers)
            self.assertEqual(recipe['parameters']['password_profile']['iterations'], 1400000)
            self.assertEqual(parts[-1], 'default')
            self.assertIn('invalid-key-exit', identifiers)
            self.assertIn('invalid-key-output-absent', identifiers)
            self.assertEqual(recipe['parameters']['private_diagnostics'], {'invalid-key': {'key-length': CMS_KEY_LENGTH_DIAGNOSTIC}})
            self.assertEqual(recipe['parameters']['openssl_queries'], {'version': 9, 'modules-directory': 9,
                             'certificate-decrypt': 0, 'private-key-decrypt': 0, 'other': 0})
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            cms_shared_recipe('unknown')

    def test_mixed_gpg_requires_both_private_keyrings_and_three_shared_restorations(self):
        for host in HOST_IDS:
            recipe = gpg_mixed_recipe(host)
            parts = case_key(recipe['key'])
            self.assertEqual(parts[2], 'gnupg')
            self.assertEqual(parts[5:9], ['file', 'login-user', 'cli', 'recipients-and-file'])
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for person in ('alice', 'bob'):
                self.assertIn('mixed-' + person + '-restored-byte-match', identifiers)
                self.assertIn('mixed-' + person + '-reference-byte-match', identifiers)
            self.assertIn('shared-file-restored-byte-match', identifiers)
            self.assertIn('shared-passphrase-restored-byte-match', identifiers)
            self.assertIn('shared-reference-byte-match', identifiers)
            self.assertEqual(recipe['parameters']['gpg_profile'], GPG_PROFILE)
            self.assertEqual(recipe['parameters']['gpg_agent_exit_codes'], [0, 2])
            self.assertEqual(parts[-1], 'default')
            self.assertIn('wrong-decrypt-exit', identifiers)
            self.assertIn('private-staging-absent', identifiers)
            self.assertEqual(recipe['parameters']['private_diagnostics']['wrong-decrypt'], {'wrong-passphrase': GPG_WRONG_PASSPHRASE})
            self.assertEqual(recipe['parameters']['gpg_invocations'], {'alice': 1, 'bob': 1, 'empty': 4})
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            gpg_mixed_recipe('unknown')

    def test_gpg_recipient_recipe_keeps_fingerprint_and_two_file_encryption_separate(self):
        for host in HOST_IDS:
            recipe = gpg_recipient_recipe(host)
            case_key(recipe['key'])
            parts = recipe['key'].split('/')
            self.assertEqual(parts[2], 'gnupg')
            self.assertEqual(parts[5:9], ['file', 'login-user', 'cli', 'recipients'])
            self.assertEqual(parts[-1], 'default')
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for run, people in (('fingerprint', ('alice',)), ('public-files', ('alice', 'bob'))):
                self.assertIn(run + '-recipient-profile', identifiers)
                for person in people:
                    self.assertIn(run + '-' + person + '-restored-byte-match', identifiers)
                    self.assertIn(run + '-' + person + '-reference-byte-match', identifiers)
            self.assertEqual(recipe['parameters']['gpg_invocations'], {'alice': 4, 'bob': 1, 'empty': 1})
            self.assertEqual(identifiers[-2:], ['agents-closed', 'cleanup-complete'])
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])
        first = gpg_recipient_recipe('debian')
        first['parameters']['gpg_invocations']['alice'] = 0
        self.assertEqual(gpg_recipient_recipe('debian')['parameters']['gpg_invocations']['alice'], 4)
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            gpg_recipient_recipe('unknown')

    def test_gpg_shared_credentials_have_separate_runs_and_first_line_keyfile_decryption(self):
        for host in HOST_IDS:
            recipe = gpg_passphrase_recipe(host)
            case_key(recipe['key'])
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            self.assertEqual(recipe['parameters']['gpg_profile'], GPG_PROFILE)
            self.assertEqual(recipe['parameters']['gpg_invocations'], 5)
            for name in ('passphrase', 'keyfile'):
                for suffix in ('encrypt-exit', 'restored-byte-match', 'reference-byte-match',
                               'reference-authenticated', 'reference-cipher-profile'):
                    self.assertIn(name + '-' + suffix, identifiers)
            self.assertIn('keyfile-decrypt-file-byte-match', identifiers)
            self.assertEqual(identifiers[-4:], ['gpg-invocations-confined', 'source-unchanged', 'private-services-absent', 'cleanup-complete'])
            self.assertTrue(recipe['key'].endswith('/default'))
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])

    def test_gpg_status_patterns_and_packet_profile_cannot_mutate_a_later_recipe(self):
        first = gpg_passphrase_recipe('debian')
        first['parameters']['gpg_profile']['cipher'] = 7
        first['parameters']['private_diagnostics']['passphrase-reference']['mdc']['line'] = 'changed'
        self.assertEqual(gpg_passphrase_recipe('debian')['parameters']['gpg_profile']['cipher'], 9)
        self.assertIn('2 9 0', gpg_passphrase_recipe('debian')['parameters']['private_diagnostics']['passphrase-reference']['mdc']['line'])
        patterns = gpg_passphrase_recipe('debian')['parameters']['private_diagnostics']['passphrase-reference']
        self.assertEqual(patterns['authenticated'], {'line': '[GNUPG:] DECRYPTION_OKAY'})
        self.assertEqual(patterns['mdc-compliance'], {'line': '[GNUPG:] DECRYPTION_INFO 2 9 0 0'})
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            gpg_passphrase_recipe('unknown')

    def test_two_recipient_recipe_requires_installed_artifact_and_both_independent_restorations(self):
        for host in HOST_IDS:
            recipe = age_recipient_recipe(host)
            case_key(recipe['key'])
            self.assertEqual(recipe['requires'], [next(item['key'] for item in pilot_recipes(host, '1'*64) if item['id'] == 'B05')])
            self.assertEqual(recipe['privilege'], 'login-user')
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertEqual(identifiers[:2], ['installed-artifact-match', 'pinned-input-match'])
            self.assertEqual(identifiers[-2:], ['source-unchanged', 'cleanup-complete'])
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for person in ('alice', 'bob'):
                self.assertIn(person + '-restored-byte-match', identifiers)
                self.assertIn(person + '-reference-byte-match', identifiers)
            for item in recipe['assertions']:
                validate_expected(item['comparison'], item['expected'])

    def test_each_age_refusal_requires_a_frozen_diagnostic_and_absent_output(self):
        for host in HOST_IDS:
            recipe = age_recipient_recipe(host)
            self.assertTrue(recipe['key'].endswith('/default'))
            self.assertEqual(recipe['parameters']['private_diagnostics'], {'classical-encrypt': {'pq-required': CLASSICAL_DIAGNOSTIC}})
            identifiers = [item['id'] for item in recipe['assertions']]
            self.assertIn('classical-output-absent', identifiers)
            self.assertIn('private-staging-absent', identifiers)

    def test_mac_rejects_a_reduced_or_foreign_file_recipe_before_execution(self):
        identity = SimpleNamespace(host_id='macos', system='Darwin')
        reduced = age_recipient_recipe('macos')
        reduced['key'] = reduced['key'].removesuffix('/default') + '/happy-only'
        for recipe in (reduced, age_recipient_recipe('debian')):
            with self.assertRaisesRegex(ValueError, 'assigned native recipe'):
                require_file_recipe(recipe, identity, 'E02')

    def test_recipes_are_independent_and_do_not_change_pilot_or_qualification(self):
        first = age_recipient_recipe('debian')
        first['parameters']['input']['bytes'] = 0
        self.assertEqual(age_recipient_recipe('debian')['parameters']['input'], BITCOIN)
        self.assertEqual(tuple(item['id'] for item in pilot_recipes('debian', '1'*64)), PILOT_IDS[:-2] + ('S01', 'E01'))
        catalog, rows = qualification_catalog()
        [row] = [row for row in rows if row['key'] == first['key']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], age_recipient_recipe('debian'))
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            age_recipient_recipe('unknown')
