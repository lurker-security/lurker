import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.catalog import key_for, pilot_recipes, qualification_catalog
from lurker_lab.suites.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.mounted_payload import payload_actions
from lurker_lab.suites.payload_spec import storage_sources
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage_commands import default_storage_profile
from lurker_lab.suites.storage_recipe import storage_case_recipe, storage_smoke_recipe, storage_smoke_key


class StorageRecipeControls(unittest.TestCase):
    def test_native_ufs1_cases_bind_distribution_package_and_each_kernel_mount(self):
        for host, identifier, package in (("archlinux", "D01", "arch"), ("ubuntu", "D03", "deb")):
            recipe = storage_case_recipe(host, identifier)
            self.assertEqual(case_key(recipe["key"])[:6], [host, identifier, "luks", "ufs1", "container", "file"])
            self.assertEqual(recipe["requires"], [key_for(host, "B05")])
            self.assertEqual(recipe["parameters"]["package_format"], package)
            self.assertEqual(recipe["parameters"]["profile"]["sector_bytes"], 512)
            ids = [step["id"] for step in recipe["assertions"]]
            self.assertEqual(ids[:3], ["installed-artifact-match", "ufs-module-selected", "ufs-formatter-ready"])
            for phase in ("write", "append", "verify"):
                expect = "open-" + phase
                self.assertEqual(ids[ids.index(expect + "-writable") + 1], expect + "-ufs-module-match")
        with self.assertRaises(ValueError):
            storage_case_recipe("debian", "D03")

    def test_all_22_cases_require_the_admitted_installed_package_and_native_defaults(self):
        for host in HOST_IDS:
            for identifier in ('S03','S04'):
                recipe=storage_smoke_recipe(host,identifier);parts=case_key(recipe['key'])
                self.assertEqual(recipe['requires'],[key_for(host,'B05')])
                self.assertEqual(parts[2:4],[default_storage_profile(host)['backend'],default_storage_profile(host)['filesystem']])
                self.assertEqual(parts[5:10],['file','login-user' if host=='macos' else 'mixed',
                                             'cli' if identifier=='S03' else 'helper','passphrase','aes'])
                self.assertEqual(recipe['parameters']['inputs'],storage_sources())
                ids=[step['id'] for step in recipe['assertions']]
                self.assertEqual(len(ids),len(set(ids)))
                for step in recipe['assertions']:validate_expected(step['comparison'],step['expected'])

    def test_every_payload_and_namespace_action_is_an_individual_frozen_assertion(self):
        for identifier in ('S03','S04'):
            recipe=storage_smoke_recipe('debian',identifier);ids=[step['id'] for step in recipe['assertions']]
            for phase in ('write','append','verify'):
                expected=['payload-'+phase+'-'+action for action in payload_actions(phase)]
                start=ids.index(expected[0]);self.assertEqual(ids[start:start+len(expected)],expected)
                self.assertLess(ids.index('open-'+phase+'-source-chain-match'),start)
                self.assertLess(start,ids.index('close-'+phase+'-native-resources-released'))
            expected=['namespace-'+action for action in NAMESPACE_ACTIONS]
            start=ids.index(expected[0]);self.assertEqual(ids[start:start+len(expected)],expected)
            self.assertLess(ids.index('payload-write-phase-complete'),start)
            self.assertLess(start,ids.index('close-write-completed'))

    def test_helper_capabilities_precede_credentials_and_response_facts_are_required_each_time(self):
        recipe=storage_smoke_recipe('openbsd','S04');ids=[step['id'] for step in recipe['assertions']]
        self.assertLess(ids.index('capabilities-match'),ids.index('create-completed'))
        for action in ('create','open-write','close-write','open-append','close-append','open-verify','close-verify'):
            for suffix in ('private-protocol-valid','response-json-valid','response-ok','response-error-absent','stderr-empty'):
                self.assertIn(action+'-'+suffix,ids)
        self.assertEqual(recipe['parameters']['input_channel'],'private-json-pipe')
        self.assertEqual(recipe['parameters']['output_policy'],'withhold')

    def test_only_physical_mac_has_happy_only_policy_and_no_destructive_options_are_planned(self):
        for host in HOST_IDS:
            recipe=storage_smoke_recipe(host,'S03');parameters=recipe['parameters']
            self.assertEqual(case_key(recipe['key'])[-1],'happy-only' if host=='macos' else 'default')
            self.assertEqual(parameters['profile']['happy_only'],host=='macos')
            self.assertFalse(parameters['force']);self.assertIsNone(parameters['access_mode_option'])
            self.assertIsNone(parameters['filesystem_option'])

    def test_recipe_changes_cannot_mutate_another_case_or_the_qualification_catalog(self):
        first=storage_smoke_recipe('debian','S03');first['parameters']['profile']['backend']='foreign'
        self.assertEqual(storage_smoke_recipe('debian','S03')['parameters']['profile']['backend'],'luks')
        self.assertEqual(len(pilot_recipes('debian','1'*64)),8)
        catalog, rows = qualification_catalog()
        [row] = [row for row in rows if row['key'] == first['key']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], storage_smoke_recipe('debian', 'S03'))
        with self.assertRaises(ValueError):storage_smoke_key('debian','S05')
