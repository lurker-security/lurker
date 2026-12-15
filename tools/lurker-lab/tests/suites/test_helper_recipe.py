import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.planning.catalog import key_for, pilot_recipes, qualification_catalog
from lurker_lab.suites.interfaces.helper_protocol import helper_capabilities
from lurker_lab.suites.interfaces.helper_recipe import helper_smoke_recipe, helper_system
from lurker_lab.suites.schema import case_key


class HelperRecipeControls(unittest.TestCase):
    def test_every_host_requires_b05_and_a_frozen_native_profile(self):
        for host in HOST_IDS:
            recipe = helper_smoke_recipe(host)
            parts = case_key(recipe['key'])
            self.assertEqual(parts[7], 'helper')
            self.assertEqual(parts[6], 'login-user')
            self.assertEqual(recipe['requires'], [key_for(host, 'B05')])
            self.assertEqual(recipe['parameters']['capabilities'], helper_capabilities(helper_system(host)))
            identifiers = [step['id'] for step in recipe['assertions']]
            self.assertEqual(identifiers[:3], ['installed-artifact-match', 'installed-helper-admitted', 'storage-inventory-readable'])
            self.assertEqual(identifiers[-3:], ['private-home-unchanged', 'installed-source-unchanged', 'storage-unchanged'])
            self.assertEqual(len(identifiers), len(set(identifiers)))
            for step in recipe['assertions']:
                validate_expected(step['comparison'], step['expected'])

    def test_every_host_requires_the_full_invalid_request_protocol(self):
        for host in HOST_IDS:
            recipe = helper_smoke_recipe(host)
            self.assertEqual(recipe['parameters']['invalid_request_policy'], 'required')
            self.assertEqual(case_key(recipe['key'])[-1], 'default')
            self.assertEqual(len(recipe['assertions']), 14)
            self.assertEqual([step['id'] for step in recipe['assertions'][7:11]],
                             ['invalid-request-completed', 'invalid-request-exit',
                              'invalid-request-json', 'invalid-request-refused'])

    def test_recipes_cannot_mutate_another_host_or_expand_the_fixed_pilot(self):
        first = helper_smoke_recipe('debian')
        first['parameters']['capabilities']['protocol_version'] = 1
        self.assertEqual(helper_smoke_recipe('debian')['parameters']['capabilities']['protocol_version'], 3)
        self.assertEqual(len(pilot_recipes('debian', '1'*64)), 8)
        catalog, rows = qualification_catalog()
        [row] = [row for row in rows if row['key'] == first['key']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], helper_smoke_recipe('debian'))
        with self.assertRaisesRegex(ValueError, 'unknown native helper host'):
            helper_smoke_recipe('unknown')
