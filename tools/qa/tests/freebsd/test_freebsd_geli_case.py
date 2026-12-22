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
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.freebsd.freebsd_geli_case import freebsd_geli_profile_case
from lurker_lab.suites.freebsd.freebsd_geli_recipe import OPERATION, freebsd_geli_metadata_recipe, freebsd_geli_recipe
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import metadata_scope_keys
from lurker_lab.suites.interfaces.terminal_worker import output_options


class FreeBSDGeliCaseControls(unittest.TestCase):
    def test_catalog_selects_three_distinct_profiles_with_install_dependency(self):
        hosts = ['freebsd']
        catalog, rows = development_catalog(hosts, 'a'*64, {'freebsd': supported_operations('freebsd')},
                                            suite='freebsd-profile')
        self.assertEqual(catalog['kind'], 'freebsd-profile-pilot')
        profiles = [catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'F01']
        self.assertEqual(len(profiles), 2)
        self.assertEqual(len({profile['key'] for profile in profiles}), 2)
        sectors = {profile['parameters']['filesystem']:
                   next(item['expected'] for item in profile['assertions'] if item['id'] == 'geli-sector-bytes')
                   for profile in profiles}
        self.assertEqual(sectors, {'btrfs': 512, 'xfs': 512})
        install = next(row['key'] for row in rows if row['id'] == 'B05')
        self.assertTrue(all(profile['requires'] == [install] for profile in profiles))
        reader, = (catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'V03')
        self.assertEqual(reader['key'], 'freebsd/V03/veracrypt/apfs/inner/file/mixed/cli/passphrase/none/reader')
        self.assertEqual(reader['requires'], [install])
        self.assertEqual(reader['fixture'], 'reader-seed')
        metadata = [catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'V09']
        self.assertEqual(len(metadata), 2)
        self.assertEqual({recipe['parameters']['credential'] for recipe in metadata}, {'passphrase', 'keyfile'})
        for recipe in metadata:
            self.assertIn(recipe['key'], metadata_scope_keys('freebsd'))
            self.assertEqual(recipe['requires'], [install])
            self.assertEqual(recipe['operation'], OPERATION)
        self.assertNotIn(OPERATION, supported_operations('debian'))
        with self.assertRaises(ValueError):
            development_catalog(['debian'], 'a'*64, {'debian': supported_operations('debian')},
                                suite='freebsd-profile')

    def test_create_failure_diagnostics_are_fixed_literals_on_withheld_output(self):
        options = freebsd_geli_recipe('btrfs')['parameters']
        patterns = options['private_diagnostics']['create']
        self.assertEqual(output_options(True, patterns)['output_policy'], 'withhold')
        self.assertEqual(patterns['btrfs-converter'], '/usr/local/sbin/ntfs2btrfs failed')

    def run_case(self, filesystem, observed_sector, expected_failure=None, *, credential=None, kdf='pbkdf2',
                 change_key=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            recipe = freebsd_geli_metadata_recipe(credential) if credential else freebsd_geli_recipe(filesystem)
            planned = {'key': recipe['key'], 'recipe_sha256': hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       'assertions': [item['id'] for item in recipe['assertions']]}
            case = Case({'deadline': utc_text(utc_now() + timedelta(seconds=600))}, planned, recipe, 'a'*64,
                        root/'results', root/'work')
            identity = SimpleNamespace(system='FreeBSD', host_id='freebsd', uid=os.getuid(), sudo='/usr/local/bin/sudo',
                                       machine='b'*64, boot='boot')
            inputs, state = object(), object()
            owner = {name: getattr(identity, name) for name in ('uid', 'host_id', 'machine', 'boot')}
            claim = {'source_parent': '/private/source', 'source_parent_identity': {},
                     'image': '/private/source/image', 'source': None}
            size_gb, size_bytes = ('4', 4294967296) if filesystem == 'btrfs' else ('0.5', 536870912)
            source = {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o100600, 'links': 1, 'bytes': size_bytes}
            profile = {'sector_bytes': observed_sector, 'cipher': 'aes-xts', 'key_bits': 256,
                       'iterations': -1 if credential == 'keyfile' else 600000, 'metadata_checksum_valid': True,
                       'version': 7, 'kdf': kdf, 'keyslots': 1, 'provider_bytes': size_bytes}
            installed = {'bytes_match': True, 'admin_owned': True}
            bound = {'claim': claim | {'source': source, 'profile': profile},
                     'state': {'status': 'closed', 'release': {'kernel_mds': 0, 'process_references': 0}}}
            before = {'valid': True}

            def admit(current, package):
                self.assertIs(package, state)
                current.check('installed-artifact-match', True)
                return '/usr/local/bin/lurker'

            def private_terminal(label, argv, cwd, environment, build, prompts, secrets, timeout_seconds, **kwargs):
                self.assertEqual(label, 'create')
                self.assertEqual(timeout_seconds, 600)
                expected_argv = [identity.sudo, '-n', '--', '/usr/local/bin/lurker', 'create',
                                 '--method', 'geli', '--filesystem', filesystem]
                if credential == 'keyfile':
                    key_path = case.work / 'payload' / 'credential.bin'
                    expected_argv.extend(('--key-file', str(key_path)))
                    self.assertEqual((prompts, secrets), ([], []))
                    self.assertTrue(key_path.read_bytes().startswith(b'\0\n'))
                    if change_key:
                        key_path.write_bytes(b'new private key')
                else:
                    self.assertEqual(prompts, ['Passphrase: ', 'Confirm passphrase: '])
                    self.assertEqual(secrets[0], secrets[1])
                    self.assertNotIn(secrets[0].decode(), argv)
                self.assertEqual(argv, [*expected_argv, claim['image'], '--size=4GiB' if size_gb == '4' else '--size=512MiB'])
                return {'status': 'completed', 'protocol_valid': True, 'exit': 0, 'argv': argv,
                        'duration_ms': 1, 'published_log': None}

            case.private_terminal_operation = Mock(side_effect=private_terminal)
            with (
                patch('lurker_lab.suites.freebsd.freebsd_fixture_case.platform.system', return_value='FreeBSD'),
                patch('lurker_lab.suites.freebsd.freebsd_fixture_case.administrator_python', return_value='/usr/local/bin/python3.15'),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.FreeBSDGeliProfileFixture.call', autospec=True,
                      side_effect=[{'claim': claim}, bound]) as call,
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.private_environment', return_value={}),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.administrator_file', return_value=(identity.sudo, 'a'*64)),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.installed_candidate', side_effect=admit),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.capture_storage', return_value=({}, before)),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.storage_leaf_matches', return_value=True),
                patch('lurker_lab.suites.freebsd.freebsd_geli_case.installed_package_unchanged', return_value=installed),
                patch('lurker_lab.suites.storage.storage_smoke_cleanup.cleanup_storage_smoke',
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
                fixture = call.call_args_list[0].args[0]
                cleanup.assert_called_once_with(case, inputs, identity, {}, None, fixture, before)
                self.assertEqual([item.args for item in call.call_args_list], [(fixture, 'prepare'), (fixture, 'bind-source')])
                for action in ('prepare', 'bind-source'):
                    self.assertEqual(fixture.request_extra(action)['profile_filesystem'], filesystem)
                self.assertFalse((case.work / 'payload').exists())

    def test_installed_profile_runs_the_frozen_create_and_cleanup_for_each_filesystem(self):
        with self.assertRaises(ValueError):
            freebsd_geli_recipe('ufs2')
        for filesystem, sector in (('btrfs', 512), ('xfs', 512)):
            with self.subTest(filesystem=filesystem):
                self.run_case(filesystem, sector)

    def test_wrong_sector_fails_original_assertion_and_still_checks_cleanup(self):
        self.run_case('xfs', 4096, expected_failure='geli-sector-bytes')

    def test_metadata_case_requires_a_matching_native_password_profile(self):
        self.run_case('ufs2', 4096, credential='passphrase')
        self.run_case('ufs2', 4096, credential='passphrase', kdf='unexpected', expected_failure='geli-kdf')

    def test_metadata_keyfile_is_private_and_cannot_change_during_create(self):
        self.run_case('ufs2', 4096, credential='keyfile', kdf='keyfile')
        self.run_case('ufs2', 4096, credential='keyfile', kdf='keyfile', change_key=True,
                      expected_failure='create-keyfile-unchanged')
