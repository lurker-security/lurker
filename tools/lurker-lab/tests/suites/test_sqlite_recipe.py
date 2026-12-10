"""R01 scope, ordered native assertions and workload isolation; no product credit."""

import hashlib
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.assertions import validate_expected
from lurker_lab.suites.catalog import LINUX
from lurker_lab.suites.mounted_sqlite import sqlite_mount_actions
from lurker_lab.suites.schema import plan_row
from lurker_lab.suites.sqlite_recipe import sqlite_profile_recipe
from lurker_lab.suites.storage_recipe import storage_case_recipe, storage_smoke_recipe


class SQLiteRecipeControls(unittest.TestCase):
    def test_each_native_case_keeps_b05_default_backend_cli_and_every_sql_assertion(self):
        for host in sorted(LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}):
            recipe = sqlite_profile_recipe(host)
            row = {name: recipe[name] for name in ('host', 'key', 'id', 'suite', 'requires')}
            row.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       assertions=[step['id'] for step in recipe['assertions']])
            plan_row(row)
            for step in recipe['assertions']: validate_expected(step['comparison'], step['expected'])
            self.assertEqual((recipe['id'], recipe['suite'], recipe['operation']), ('R01', 'regression', 'sqlite-profile'))
            self.assertEqual([key.split('/')[1] for key in recipe['requires']], ['B05'])
            self.assertEqual(recipe['parameters']['frontend'], 'cli')
            self.assertEqual(recipe['parameters']['inputs'], {})
            self.assertFalse(recipe['parameters']['namespace'])
            identifiers = [step['id'] for step in recipe['assertions']]
            self.assertEqual(len(identifiers), len(set(identifiers)))
            self.assertIn('sqlite-runtime-ready', identifiers)
            self.assertFalse(any(name.startswith('namespace-') or 'pdf' in name for name in identifiers))
            for phase in ('write', 'append', 'verify'):
                expected = ['payload-'+phase+'-'+name for name in sqlite_mount_actions(phase)]
                expected.append('payload-'+phase+'-source-chain-stable')
                offset = identifiers.index(expected[0])
                self.assertEqual(identifiers[offset:offset+len(expected)], expected)
            self.assertEqual(identifiers[-2:], ['native-inventory-restored', 'cleanup-complete'])

    def test_canonical_smoke_recipe_is_unchanged_and_dispatch_is_exact(self):
        for host in ('debian', 'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'):
            original = storage_smoke_recipe(host, 'S03')
            selected = storage_case_recipe(host, 'R01')
            selected['parameters']['profile']['backend'] = 'changed'
            self.assertEqual(storage_smoke_recipe(host, 'S03'), original)
            for identifier in ('S03', 'S04'):
                self.assertEqual(storage_case_recipe(host, identifier), storage_smoke_recipe(host, identifier))
            with self.assertRaises(ValueError): storage_case_recipe(host, 'R02')

    def test_unimplemented_native_adapters_cannot_select_r01(self):
        for host in set(HOST_IDS) - (LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd'}):
            with self.assertRaises(ValueError): sqlite_profile_recipe(host)
