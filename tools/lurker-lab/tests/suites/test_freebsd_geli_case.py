"""Check F01 dispatch, original assertions, and cleanup using inert controls."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.suites.commands import utc_now, utc_text
from lurker_lab.suites.development_catalog import development_catalog
from lurker_lab.suites.freebsd_geli_case import freebsd_geli_profile_case
from lurker_lab.suites.freebsd_geli_recipe import OPERATION, freebsd_geli_metadata_recipe, freebsd_geli_recipe
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.qualification_scope import metadata_scope_keys
from lurker_lab.suites.terminal_worker import output_options


class FreeBSDGeliCaseControls(unittest.TestCase):
    def test_catalog_selects_three_distinct_profiles_with_install_dependency(self):
        hosts = ['freebsd']
        catalog, rows = development_catalog(hosts, 'a'*64, {'freebsd': supported_operations('freebsd')},
                                            suite='freebsd-profile')
        self.assertEqual(catalog['kind'], 'freebsd-profile-pilot')
        profiles = [catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'F01']
        self.assertEqual(len(profiles), 3)
        self.assertEqual(len({profile['key'] for profile in profiles}), 3)
        sectors = {profile['parameters']['filesystem']:
                   next(item['expected'] for item in profile['assertions'] if item['id'] == 'geli-sector-bytes')
                   for profile in profiles}
        self.assertEqual(sectors, {'btrfs': 512, 'ufs2': 4096, 'xfs': 512})
        install = next(row['key'] for row in rows if row['id'] == 'B05')
        self.assertTrue(all(profile['requires'] == [install] for profile in profiles))
        reader, = (catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'V03')
        self.assertEqual(reader['key'], 'freebsd/V03/veracrypt/apfs/inner/file/mixed/cli/passphrase/none/reader')
        self.assertEqual(reader['requires'], [install])
        self.assertEqual(reader['fixture'], 'reader-seed')
        metadata, = (catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'V09')
        self.assertIn(metadata['key'], metadata_scope_keys('freebsd'))
        self.assertEqual(metadata['requires'], [install])
        self.assertEqual(metadata['operation'], OPERATION)
        self.assertNotIn(OPERATION, supported_operations('debian'))
        with self.assertRaises(ValueError):
            development_catalog(['debian'], 'a'*64, {'debian': supported_operations('debian')},
                                suite='freebsd-profile')

    def test_create_failure_diagnostics_are_fixed_literals_on_withheld_output(self):
        options = freebsd_geli_recipe('btrfs')['parameters']
        patterns = options['private_diagnostics']['create']
        self.assertEqual(output_options(True, patterns)['output_policy'], 'withhold')
        self.assertEqual(patterns['btrfs-converter'], '/usr/local/sbin/ntfs2btrfs failed')

    def run_case(self, filesystem, observed_sector, expected_failure=None, *, metadata=False, kdf='pbkdf2'):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            recipe = freebsd_geli_metadata_recipe() if metadata else freebsd_geli_recipe(filesystem)
            planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       'assertions': [item['id'] for item in recipe['assertions']]}
            case = Case({'deadline': utc_text(utc_now() + timedelta(seconds=600))}, planned, recipe, 'a'*64,
                        root/'results', root/'work')
            identity = SimpleNamespace(system='FreeBSD', host_id='freebsd', uid=os.getuid(), sudo='/usr/local/bin/sudo')
            inputs, state, owner = object(), object(), object()
            claim = {'source_parent': '/private/source', 'source_parent_identity': {},
                     'image': '/private/source/image', 'source': None}
            size_gb, size_bytes = ('4', 4294967296) if filesystem == 'btrfs' else ('0.5', 536870912)
            source = {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o100600, 'links': 1, 'bytes': size_bytes}
            profile = {'sector_bytes': observed_sector, 'cipher': 'aes-xts', 'key_bits': 256,
                       'iterations': 600000, 'metadata_checksum_valid': True,
                       'version': 7, 'kdf': kdf, 'keyslots': 1, 'provider_bytes': size_bytes}
            installed = {'bytes_match': True, 'admin_owned': True}
            bound = {'claim': claim | {'source': source, 'profile': profile},
                     'state': {'status': 'closed', 'release': {'kernel_mds': 0, 'process_references': 0}}}
            fixture = SimpleNamespace(filesystem=filesystem, call=Mock(side_effect=[{'claim': claim}, bound]))
            before = {'valid': True}

            def admit(current, package):
                self.assertIs(package, state)
                current.check('installed-artifact-match', True)
                return '/usr/local/bin/lurker'

            def private_terminal(label, argv, cwd, environment, build, prompts, secrets, **kwargs):
                self.assertEqual(label, 'create')
                self.assertEqual(argv, [identity.sudo, '-n', '--', '/usr/local/bin/lurker', 'create',
                                        '--type', 'geli', '--filesystem', filesystem, claim['image'], size_gb])
                self.assertEqual(prompts, ['Passphrase: ', 'Confirm passphrase: '])
                self.assertEqual(secrets[0], secrets[1])
                self.assertNotIn(secrets[0].decode(), argv)
                return {'status': 'completed', 'protocol_valid': True, 'exit': 0, 'argv': argv,
                        'duration_ms': 1, 'published_log': None}

            case.private_terminal_operation = Mock(side_effect=private_terminal)
            with (
                patch('lurker_lab.suites.freebsd_geli_case.FreeBSDGeliProfileFixture', return_value=fixture),
                patch('lurker_lab.suites.freebsd_geli_case.private_environment', return_value={}),
                patch('lurker_lab.suites.freebsd_geli_case.administrator_file', return_value=(identity.sudo, 'a'*64)),
                patch('lurker_lab.suites.freebsd_geli_case.installed_candidate', side_effect=admit),
                patch('lurker_lab.suites.freebsd_geli_case.capture_storage', return_value=({}, before)),
                patch('lurker_lab.suites.freebsd_geli_case.storage_leaf_matches', return_value=True),
                patch('lurker_lab.suites.freebsd_geli_case.installed_package_unchanged', return_value=installed),
                patch('lurker_lab.suites.freebsd_geli_case.cleanup_storage_smoke',
                      return_value={'inventory_restored': True, 'clean': True}) as cleanup
            ):
                args = case, inputs, identity, state, owner
                if expected_failure:
                    with self.assertRaisesRegex(CaseFailed, expected_failure):
                        freebsd_geli_profile_case(*args)
                    self.assertEqual(case.steps[-1]['id'], expected_failure)
                else:
                    freebsd_geli_profile_case(*args)
                    self.assertEqual([step['id'] for step in case.steps], planned['assertions'])
                cleanup.assert_called_once_with(case, inputs, identity, {}, None, fixture, before)
                self.assertEqual([call.args for call in fixture.call.call_args_list], [('prepare',), ('bind-source',)])

    def test_installed_profile_runs_the_frozen_create_and_cleanup_for_each_filesystem(self):
        for filesystem, sector in (('btrfs', 512), ('xfs', 512), ('ufs2', 4096)):
            with self.subTest(filesystem=filesystem):
                self.run_case(filesystem, sector)

    def test_wrong_sector_fails_original_assertion_and_still_checks_cleanup(self):
        self.run_case('xfs', 4096, expected_failure='geli-sector-bytes')

    def test_metadata_case_requires_a_matching_native_password_profile(self):
        self.run_case('ufs2', 4096, metadata=True)
        self.run_case('ufs2', 4096, metadata=True, kdf='unexpected', expected_failure='geli-kdf')
