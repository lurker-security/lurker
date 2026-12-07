import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.assertions import validate_expected
from lurker_lab.suites.catalog import BITCOIN, PILOT_IDS, pilot_recipes, qualification_catalog
from lurker_lab.suites.file_catalog import CLASSICAL_DIAGNOSTIC, age_recipient_recipe
from lurker_lab.suites.schema import case_key


class FileCatalogTests(unittest.TestCase):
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

    def test_mac_recipe_excludes_all_intentional_rejections(self):
        recipe = age_recipient_recipe('macos')
        self.assertTrue(recipe['parameters']['happy_only'])
        self.assertTrue(recipe['key'].endswith('/happy-only'))
        self.assertEqual(recipe['parameters']['private_diagnostics'], {})
        self.assertFalse(any(item['id'].startswith('classical-') for item in recipe['assertions']))

    def test_vm_refusal_has_a_frozen_diagnostic_class_and_absence_assertions(self):
        recipe = age_recipient_recipe('debian')
        self.assertFalse(recipe['parameters']['happy_only'])
        self.assertEqual(recipe['parameters']['private_diagnostics'], {'classical-encrypt': {'pq-required': CLASSICAL_DIAGNOSTIC}})
        self.assertIn('classical-output-absent', [item['id'] for item in recipe['assertions']])
        self.assertIn('private-staging-absent', [item['id'] for item in recipe['assertions']])

    def test_recipes_are_independent_and_do_not_change_pilot_or_admit_incomplete_qualification(self):
        first = age_recipient_recipe('debian')
        first['parameters']['input']['bytes'] = 0
        self.assertEqual(age_recipient_recipe('debian')['parameters']['input'], BITCOIN)
        self.assertEqual(tuple(item['id'] for item in pilot_recipes('debian', '1'*64)), PILOT_IDS[:-2] + ('S01', 'E01'))
        with self.assertRaisesRegex(ValueError, 'not complete'):
            qualification_catalog()
        with self.assertRaisesRegex(ValueError, 'unknown native'):
            age_recipient_recipe('unknown')
