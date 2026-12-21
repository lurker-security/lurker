"""Check that full-round candidates match their executable native selections."""

import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.suites.bsd.bsd_veracrypt_reboot import bsd_veracrypt_reboot_recipe
from lurker_lab.suites.planning.catalog import LINUX, key_for, qualification_catalog
from lurker_lab.suites.planning.development_catalog import DIRECTORY_METADATA_HOSTS, development_catalog
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.suites.planning.qualification_candidates import qualification_candidates
from lurker_lab.suites.planning.qualification_requirements import other_qualification_gaps, required_fixed_keys
from lurker_lab.suites.planning.qualification_scope import bsd_macos_worker_loss_keys, metadata_scope_keys, refusal_scope_keys, storage_scope_keys
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_recipe import storage_case_recipe
from lurker_lab.suites.interfaces.terminal_worker import output_options
from lurker_lab.suites.worker import required_capabilities, required_tools


class QualificationCandidateTests(unittest.TestCase):
    def setUp(self):
        self.registered = {host: supported_operations(host) for host in HOST_IDS}

    def test_openbsd_crypto_exchange_files_use_the_full_native_payload(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        required = {key for key in storage_scope_keys('openbsd') if '/softraid/' in key and '/inner/file/' in key
                    and key.split('/')[3] in {'ntfs', 'exfat'}}
        selected = [row for row in rows if row['key'] in required]
        self.assertEqual({row['key'] for row in selected}, required)
        self.assertEqual(len(selected), 2)
        for row in selected:
            recipe = catalog['recipes'][row['recipe_sha256']]
            filesystem = row['key'].split('/')[3]
            self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'fuse')
            self.assertEqual(recipe['parameters']['filesystem_option'], filesystem)
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            self.assertLess(checks.index('namespace-rename-file'), checks.index('payload-verify-source-chain-stable'))
            self.assertLess(checks.index('bsd-unrelated-access-denied'), checks.index('cleanup-complete'))

    def test_mac_native_image_storage_freezes_the_full_workload(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, self.registered, suite='macos-storage')
        images = [row for row in rows if row['id'] == 'V01' and '/inner/file/' in row['key']
                  and row['key'].split('/')[2] in {'apple', 'apfs'}]
        required = {key for key in storage_scope_keys('macos') if '/inner/file/' in key
                    and tuple(key.split('/')[2:4]) in {('apple', 'apfs'), ('apple', 'exfat'), ('apple', 'ext4'),
                                                        ('apple', 'fat32'), ('apple', 'ntfs'), ('apple', 'zfs'), ('apfs', 'apfs')}}
        self.assertEqual({row['key'] for row in images}, required)
        for row in images:
            recipe = catalog['recipes'][row['recipe_sha256']]
            ext4 = recipe['parameters']['filesystem'] == 'ext4'
            self.assertEqual(recipe['operation'], 'macos-ext4-storage' if ext4 else 'macos-image-storage')
            self.assertEqual(required_capabilities(recipe), {'macos.fuse-t-installation'} if ext4 else set())
            mount_modes = recipe['parameters']['filesystem'] in {'exfat', 'fat32'}
            ntfs = recipe['parameters']['filesystem'] == 'ntfs'
            zfs = recipe['parameters']['filesystem'] == 'zfs'
            self.assertEqual(required_tools(recipe), {'python', 'cc'} if mount_modes or ext4 or ntfs or zfs else {'python'})
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            self.assertLess(checks.index('write-payload-phase-complete'), checks.index('namespace-move-file-between-parents'))
            self.assertLess(checks.index('append-payload-phase-complete'), checks.index('verify-original-native-mount'))
            self.assertLess(checks.index('macos-unrelated-payload-denied'), checks.index('verify-close-exit'))
            self.assertIn('macos-owner-payload-match' if mount_modes or ntfs else 'macos-owner-payload-private', checks)
            self.assertIn('installed-source-unchanged', checks)
            if ext4:
                self.assertLess(checks.index('pinned-inputs-match'), checks.index('native-ext4-tools-ready'))
                self.assertLess(checks.index('image-level-encryption'), checks.index('write-original-native-mount'))
            if ntfs or zfs:
                self.assertEqual(recipe['parameters']['size_gb'], '0.5')
                tool_check = 'native-ntfs-tools-ready' if ntfs else 'native-openzfs-tools-ready'
                self.assertLess(checks.index(tool_check), checks.index('create-terminal-protocol'))
                self.assertLess(checks.index('image-level-encryption'), checks.index('write-original-native-mount'))

    def test_mac_veracrypt_storage_binds_native_filesystems_and_package_checks(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, self.registered, suite='macos-storage')
        cases = [row for row in rows if row['key'].startswith('macos/V01/veracrypt/') and '/inner/file/' in row['key']]
        required = {key for key in storage_scope_keys('macos') if key.startswith('macos/V01/veracrypt/')
                    and '/inner/file/' in key and key.split('/')[3] in {'apfs', 'btrfs', 'xfs', 'ufs2', 'exfat', 'ext4', 'fat32', 'ntfs', 'zfs'}}
        self.assertEqual({row['key'] for row in cases}, required)
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            filesystem = recipe['parameters']['filesystem']
            capabilities = {'macos.macfuse-installation'}
            if filesystem == 'ext4':
                capabilities.add('macos.fuse-t-installation')
            self.assertEqual(required_capabilities(recipe), capabilities)
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            if filesystem in {'exfat', 'fat32'}:
                self.assertLess(checks.index('pinned-inputs-match'), checks.index('engine-baseline-readable'))
                self.assertLess(checks.index('macos-owner-payload-match'), checks.index('macos-unrelated-payload-denied'))
                self.assertLess(checks.index('verify-detached'), checks.index('original-headers-preserved'))
            elif filesystem == 'ext4':
                self.assertLess(checks.index('pinned-inputs-match'), checks.index('native-ext4-tools-ready'))
                self.assertIn('macos-owner-payload-private', checks)
                self.assertLess(checks.index('verify-detached'), checks.index('original-headers-preserved'))
            elif filesystem == 'ntfs':
                self.assertLess(checks.index('engine-baseline-readable'), checks.index('native-ntfs-tools-ready'))
                self.assertLess(checks.index('native-ntfs-tools-ready'), checks.index('create-terminal-protocol'))
                self.assertIn('macos-owner-payload-match', checks)
                self.assertLess(checks.index('verify-detached'), checks.index('original-headers-preserved'))
            elif filesystem == 'apfs':
                self.assertLess(checks.index('engine-baseline-readable'), checks.index('create-terminal-protocol'))
                self.assertIn('macos-owner-payload-private', checks)
                self.assertLess(checks.index('verify-detached'), checks.index('original-headers-preserved'))
            elif filesystem == 'zfs':
                self.assertLess(checks.index('engine-baseline-readable'), checks.index('native-openzfs-tools-ready'))
                self.assertLess(checks.index('native-openzfs-tools-ready'), checks.index('create-terminal-protocol'))
                self.assertIn('macos-owner-payload-private', checks)
                self.assertLess(checks.index('verify-detached'), checks.index('original-headers-preserved'))
            else:
                driver = 'native-ufs2-admitted' if filesystem == 'ufs2' else 'native-guardian-admitted'
                self.assertLess(checks.index(driver), checks.index('pinned-inputs-match'))
                self.assertIn('macos-owner-payload-private', checks)
            self.assertLess(checks.index('write-original-native-mount'), checks.index('namespace-move-file-between-parents'))
            self.assertLess(checks.index('macos-unrelated-payload-denied'), checks.index('verify-detached'))

    def test_mac_partition_storage_freezes_both_device_routes_and_their_cleanup(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, self.registered, suite='macos-storage')
        cases = [row for row in rows if row['id'] == 'V01' and '/inner/device/' in row['key']]
        required = {key for key in storage_scope_keys('macos') if '/V01/' in key and '/inner/device/' in key}
        self.assertEqual(len(cases), 2)
        self.assertEqual({row['key'] for row in cases}, required)
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            veracrypt = recipe['parameters']['backend'] == 'veracrypt'
            self.assertEqual(recipe['operation'], 'macos-partition-storage')
            self.assertEqual(recipe['fixture'], 'private-virtual-gpt-partition')
            self.assertEqual(required_capabilities(recipe), {'macos.macfuse-installation'} if veracrypt else set())
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            paired = row['key'].replace('/device/mixed/', '/file/login-user/')
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05', 'V01'])
            self.assertEqual(row['requires'][1], paired)
            checks = row['assertions']
            self.assertLess(checks.index('virtual-data-partition-admitted'), checks.index('create-exit'))
            self.assertLess(checks.index('write-partition-closed'), checks.index('append-original-native-mount'))
            self.assertLess(checks.index('macos-unrelated-payload-denied'), checks.index('verify-partition-closed'))
            self.assertEqual('original-headers-preserved' in checks, veracrypt)
            self.assertEqual(checks[-2:], ['installed-source-unchanged', 'cleanup-complete'])

    def test_mac_directory_storage_freezes_separate_plain_native_backings(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, self.registered, suite='macos-storage')
        directories = [row for row in rows if row['id'] == 'V02']
        required = {key for key in storage_scope_keys('macos') if '/V02/' in key}
        self.assertEqual(len(directories), 18)
        self.assertEqual({row['key'] for row in directories}, required)
        for row in directories:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'macos-directory-storage')
            filesystem = recipe['parameters']['filesystem']
            native_image = filesystem in {'apfs', 'ntfs', 'zfs'}
            required_tools = {'macos.fuse-t-installation'} if native_image else {'macos.fuse-t-installation', 'macos.macfuse-installation'}
            self.assertEqual(required_capabilities(recipe), required_tools)
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            backing = f'plain-{filesystem}-image-admitted' if native_image else 'local-macfuse-backing'
            retired = f'{filesystem}-backing-retired' if native_image else 'backing-driver-retired'
            self.assertLess(checks.index(backing), checks.index('create-exit'))
            self.assertLess(checks.index('write-payload-phase-complete'), checks.index('namespace-move-file-between-parents'))
            self.assertLess(checks.index('verify-detached'), checks.index(retired))


    def test_dragonfly_y04_requires_capacity_and_caller_engine_on_all_five_backings(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-platform')
        y04 = [row for row in rows if row['id'] == 'Y04']
        self.assertEqual(len(y04), 5)
        self.assertEqual({row['key'].split('/')[3] for row in y04}, {'hammer2', 'ufs1', 'ext4', 'exfat', 'ntfs'})
        for row in y04:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['parameters']['backend'], 'gocryptfs')
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse'})
            checks = row['assertions']
            for phase in ('write', 'append', 'verify'):
                offset = checks.index(phase + '-mount-identified') + 1
                self.assertEqual(checks[offset:offset + 2], [phase + '-capacity-page-rounded', phase + '-engine-caller-uid'])
            self.assertIn('verify-detached', checks)
            self.assertEqual(checks[-2:], ['native-inventory-restored', 'cleanup-complete'])
        absent = y04[0]['key']
        self.assertIn('1 DragonFly Y04 gocryptfs backing routes, starting with ' + absent,
                      other_qualification_gaps([row for row in rows if row['key'] != absent]))

    def test_dragonfly_y06_uses_a_separate_case_for_each_engine_and_fault(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-platform')
        y06 = [row for row in rows if row['id'] == 'Y06']
        self.assertEqual(len(y06), 9)
        routes = {(parts[2], parts[-1]) for row in y06 if (parts := row['key'].split('/'))[6] == 'mixed'}
        self.assertEqual(routes, {(backend, variant) for backend in ('gocryptfs', 'cryfs', 'cryptomator')
                                  for variant in ('helper-lifecycle', 'worker-loss', 'monitor-loss')})
        for row in y06:
            backend, variant = row['key'].split('/')[2], row['key'].split('/')[-1]
            self.assertIn('/helper/passphrase/none/', row['key'])
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse'})
            checks = row['assertions']
            self.assertEqual('cryfs-upstream-allocator-provenance' in checks, backend == 'cryfs')
            if variant == 'helper-lifecycle':
                self.assertLess(checks.index('write-native-roles-match'), checks.index('write-close-helper-ok'))
            else:
                self.assertLess(checks.index('write-payload-phase-complete'), checks.index('fault-target-exited'))
                self.assertLess(checks.index('fault-session-removed'), checks.index('append-helper-ok'))
            self.assertLess(checks.index('verify-payload-verify-second-txt'), checks.index('verify-close-helper-ok'))
        missing = next(row['key'] for row in y06 if '/cryfs/' in row['key'] and row['key'].endswith('/monitor-loss'))
        without_monitor = [row for row in rows if row['key'] != missing]
        self.assertIn('1 DragonFly Y06 helper and process-loss routes, starting with ' + missing,
                      other_qualification_gaps(without_monitor))

    def test_dragonfly_r03_uses_the_installed_cli_and_original_payload_for_each_worker(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='regression')
        _, platform_rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-platform')
        r03 = [row for row in rows if row['id'] == 'R03']
        self.assertEqual(len(r03), 3)
        self.assertEqual(r03, [row for row in platform_rows if row['id'] == 'R03'])
        self.assertEqual({row['key'] for row in r03}, set(bsd_macos_worker_loss_keys('dragonflybsd')))
        for row in r03:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['parameters']['fault_role'], 'worker')
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            self.assertIn('create-terminal-protocol', checks)
            self.assertNotIn('installed-helper-admitted', checks)
            self.assertLess(checks.index('write-payload-sync-mount-root'), checks.index('fault-target-exited'))
            self.assertLess(checks.index('fault-close-reported'), checks.index('fault-session-removed'))
            self.assertLess(checks.index('fault-session-removed'), checks.index('append-terminal-protocol'))
            self.assertLess(checks.index('verify-payload-verify-second-txt'), checks.index('verify-close-exit'))
            self.assertEqual(checks[-2:], ['native-inventory-restored', 'cleanup-complete'])

    def test_freebsd_and_netbsd_r03_freeze_the_exact_cli_worker_loss_routes(self):
        hosts = ('freebsd', 'netbsd')
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='regression')
        r03 = [row for row in rows if row['id'] == 'R03']
        self.assertEqual(len(r03), 4)
        self.assertEqual({row['key'] for row in r03}, {key for host in hosts for key in bsd_macos_worker_loss_keys(host)})
        for row in r03:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            self.assertLess(checks.index('write-payload-sync-mount-root'), checks.index('fault-target-exited'))
            self.assertLess(checks.index('fault-session-removed'), checks.index('append-terminal-protocol'))
            self.assertLess(checks.index('verify-payload-verify-second-txt'), checks.index('verify-close-exit'))
            self.assertEqual(checks[-2:], ['native-inventory-restored', 'cleanup-complete'])

    def test_dragonfly_luks1_profiles_freeze_the_native_cipher_and_authenticate_ufs1(self):
        host = 'dragonflybsd'
        catalog, rows = development_catalog([host], '1' * 64, self.registered, suite='dragonfly-luks1-metadata')
        rows = [row for row in rows if row['id'] == 'V09']
        self.assertEqual({row['key'] for row in rows}, {key for key in metadata_scope_keys(host) if '/luks1/' in key})
        self.assertEqual(len(rows), 6)
        for row in rows:
            recipe = catalog['recipes'][row['recipe_sha256']]
            cipher = recipe['parameters']['profile']['cipher']
            argv = storage_cli_command(host, '/usr/local/bin/lurker', 'create', '/private/image', '/private/mnt',
                                       create_profile=recipe['parameters']['create_profile'])
            self.assertEqual(argv, ['/usr/local/bin/lurker', 'create', '--method', 'luks1', '--cipher', cipher, '/private/image', '--size=512MiB'])
            self.assertEqual(required_capabilities(recipe), {'setting.dragonfly.device-mapper'})
            self.assertLess(row['assertions'].index('original-ufs1-authenticated'),
                            row['assertions'].index('original-resources-released'))

    def test_bsd_veracrypt_profiles_cover_all_ciphers_and_both_credential_types(self):
        hosts = ['dragonflybsd', 'freebsd', 'openbsd']
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='bsd-veracrypt-metadata')
        cases = [row for row in rows if row['id'] == 'V09']
        self.assertEqual({row['key'] for row in cases},
                         {key for host in hosts for key in metadata_scope_keys(host) if '/veracrypt/' in key})
        self.assertEqual(len(cases), 18)
        for row in cases:
            profile = catalog['recipes'][row['recipe_sha256']]['parameters']['native_profile']
            if row['host'] == 'dragonflybsd':
                self.assertEqual((profile['pbkdf2_hash'], profile['iterations']), ('sha512', 500000))
                self.assertIn('native-hammer2-identified', row['assertions'])
            else:
                self.assertEqual(profile['kdf'], 'HMAC-SHA-512')
            self.assertIn('original-headers-preserved', row['assertions'])

    def test_dragonfly_disk_metadata_reuses_one_package_for_both_formats(self):
        host = 'dragonflybsd'
        _, rows = development_catalog([host], '1' * 64, self.registered, suite='dragonfly-disk-metadata')
        expected = {key for key in metadata_scope_keys(host) if key.split('/')[2] in {'luks1', 'veracrypt'}}
        self.assertEqual({row['key'] for row in rows if row['id'] == 'V09'}, expected)
        self.assertEqual(sum(row['id'] == 'B04' for row in rows), 1)
        self.assertEqual(sum(row['id'] == 'B05' for row in rows), 1)
        with self.assertRaisesRegex(ValueError, 'requires the DragonFly BSD host'):
            development_catalog(['freebsd'], '1' * 64, self.registered, suite='dragonfly-disk-metadata')

    def test_openbsd_softraid_metadata_binds_the_native_profile_to_ffs2(self):
        host = 'openbsd'
        catalog, rows = development_catalog([host], '1' * 64, self.registered, suite='openbsd-softraid-metadata')
        profiles = {row['key'].split('/')[2]: row for row in rows if row['id'] == 'V09'}
        self.assertEqual(set(profiles), {'softraid', 'raid1c'})
        row = profiles['softraid']
        self.assertIn(row['key'], metadata_scope_keys(host))
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(recipe['parameters']['native_profile']['kdf'], 'bcrypt-pbkdf')
        self.assertEqual(required_capabilities(recipe), {'setting.openbsd.memory-maps'})
        self.assertLess(row['assertions'].index('native-profile-match'), row['assertions'].index('original-ffs2-authenticated'))
        self.assertLess(row['assertions'].index('original-ffs2-authenticated'), row['assertions'].index('native-profile-stable'))
        mirror = profiles['raid1c']
        self.assertIn(mirror['key'], metadata_scope_keys(host))
        mirror_recipe = catalog['recipes'][mirror['recipe_sha256']]
        self.assertEqual(mirror_recipe['parameters']['native_profile']['member_count'], 2)
        self.assertEqual(required_capabilities(mirror_recipe), {'setting.openbsd.memory-maps'})
        self.assertLess(mirror['assertions'].index('original-ffs2-and-both-members-authenticated'),
                        mirror['assertions'].index('native-profiles-stable'))

    def test_login_user_veracrypt_refuses_wrong_input_before_the_verified_reopen(self):
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-userspace-veracrypt')
        cases = [row for row in rows if row['id'] == 'V04']
        self.assertEqual({row['key'] for row in cases},
                         {key for host in LINUX for key in refusal_scope_keys(host)
                          if '/V04/veracrypt/' in key and '/login-user/' in key})
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse'})
            self.assertEqual(row['assertions'][10:18], ['write-resources-released', 'wrong-terminal-protocol',
                             'wrong-credential-refused', 'wrong-resources-absent', 'wrong-ciphertext-unchanged',
                             'verify-terminal-protocol', 'verify-exit', 'verify-native-mount-match'])

    def test_login_user_veracrypt_duplicate_tests_the_same_file_and_its_hard_link(self):
        _, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-userspace-veracrypt')
        cases = [row for row in rows if row['id'] == 'V05']
        self.assertEqual({row['key'] for row in cases},
                         {key for host in LINUX for key in refusal_scope_keys(host)
                          if '/V05/veracrypt/' in key and '/login-user/' in key})
        for row in cases:
            self.assertEqual(row['assertions'][9:18], ['duplicate-fixture-ready', 'duplicate-original-terminal-protocol',
                             'duplicate-original-refused', 'duplicate-original-source-stable',
                             'duplicate-hardlink-terminal-protocol', 'duplicate-hardlink-refused',
                             'duplicate-hardlink-source-stable', 'duplicate-leaves-retired', 'write-close-exit'])

    def test_login_user_veracrypt_busy_close_requires_the_original_consumer_and_payload(self):
        _, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-userspace-veracrypt')
        cases = [row for row in rows if row['id'] == 'V06']
        self.assertEqual({row['key'] for row in cases},
                         {key for host in LINUX for key in refusal_scope_keys(host)
                          if '/V06/veracrypt/' in key and '/login-user/' in key})
        for row in cases:
            self.assertEqual(row['assertions'][9:16], ['busy-consumer-admitted', 'busy-terminal-protocol', 'busy-close-refused',
                             'busy-source-stable', 'busy-consumer-released', 'write-close-exit', 'write-resources-released'])

    def test_linux_force_requires_both_credentials_and_the_closed_and_attached_checks(self):
        _, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-force')
        cases = [row for row in rows if row['id'] == 'L03']
        self.assertEqual({row['key'] for row in cases},
                         {f'{host}/L03/luks/btrfs/inner/file/mixed/cli/{credential}/aes/default'
                          for host in LINUX for credential in ('passphrase', 'keyfile')})
        for row in cases:
            steps = row['assertions']
            self.assertLess(steps.index('force-closed-atomic-publication'), steps.index('created-source-owned'))
            self.assertLess(steps.index('namespace-source-chain-stable'), steps.index('force-open-refused'))
            self.assertLess(steps.index('force-open-payload-unchanged'), steps.index('close-write-completed'))
        _, combined = qualification_candidates('1' * 64, self.registered)
        self.assertFalse(any('Linux L03' in gap for gap in other_qualification_gaps(combined)))
        missing = [row for row in combined if row['key'] != cases[0]['key']]
        self.assertTrue(any('1 Linux L03' in gap for gap in other_qualification_gaps(missing)))

    def test_linux_ufs1_lifecycle_reuses_the_assigned_native_module_checks(self):
        hosts = sorted(LINUX)
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='distribution')
        routes = [row for row in rows if row['id'] == 'V01']
        self.assertEqual({(row['host'], row['key'].split('/')[2]) for row in routes},
                         {(host, backend) for host in hosts for backend in ('luks', 'luks1', 'veracrypt')})
        self.assertEqual(len(routes), 6 * len(hosts))
        for row in routes:
            self.assertIn(row['key'], storage_scope_keys(row['host']))
            steps = row['assertions']
            device = '/device/' in row['key']
            self.assertLess(steps.index('ufs-module-selected'), steps.index('create-exit'))
            match = 'open-verify-ufs-driver-match' if device else 'open-verify-ufs-module-match'
            close = 'close-verify-exit' if device else 'close-verify-completed'
            self.assertLess(steps.index(match), steps.index('reopened-ufs1-owner-access'))
            self.assertLess(steps.index('reopened-ufs1-unrelated-access-denied'), steps.index('ufs1-feature-observations-recorded'))
            self.assertLess(steps.index('ufs1-feature-observations-recorded'), steps.index(close))
            if device:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.ufs'})

    def test_linux_ufs1_directory_lifecycle_requires_the_original_loaded_module(self):
        hosts = sorted(LINUX)
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='linux-directory')
        cases = [row for row in rows if row['id'] == 'V02' and '/ufs1/' in row['key']]
        self.assertEqual({(row['host'], row['key'].split('/')[2]) for row in cases},
                         {(host, backend) for host in hosts
                          for backend in ('gocryptfs', 'cryfs', 'cryptomator')})
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'kernel.module.ufs'})
            self.assertIn(row['key'], storage_scope_keys(row['host']))
            steps = row['assertions']
            self.assertLess(steps.index('plain-ufs1-backing'), steps.index('backing-loaded-ufs-module-match'))
            self.assertLess(steps.index('backing-loaded-ufs-module-match'), steps.index('create-exit'))

    def test_linux_btrfs_adds_the_kernel_veracrypt_file_lifecycle(self):
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-btrfs')
        routes = [row for row in rows if row['id'] == 'V01' and '/veracrypt/btrfs/inner/file/' in row['key']]
        self.assertEqual(len(routes), len(LINUX))
        for row in routes:
            self.assertIn(row['key'], storage_scope_keys(row['host']))
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['parameters']['create_profile'], {'backend': 'veracrypt', 'cipher': 'aes'})
            self.assertIn('namespace-move-file-between-parents', row['assertions'])
            self.assertIn('reopened-btrfs-unrelated-access-denied', row['assertions'])
            self.assertIn('btrfs-feature-observations-recorded', row['assertions'])

    def test_linux_veracrypt_block_file_selections_keep_the_frozen_filesystem(self):
        for filesystem in ('ext4', 'xfs', 'exfat', 'ntfs'):
            catalog, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite=f'linux-{filesystem}')
            routes = [row for row in rows if row['id'] == 'V01' and f'/veracrypt/{filesystem}/inner/file/' in row['key']]
            self.assertEqual({row['key'] for row in routes}, {
                f'{host}/V01/veracrypt/{filesystem}/inner/file/mixed/cli/passphrase/aes/default' for host in LINUX})
            for row in routes:
                self.assertIn(row['key'], storage_scope_keys(row['host']))
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['filesystem_option'], filesystem)
                if filesystem == 'ntfs':
                    self.assertIn('native-ntfs-ready', row['assertions'])
                    self.assertIn('verify-ntfs-unrelated-access-denied', row['assertions'])
                else:
                    self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', f'kernel.module.{filesystem}'})

    def test_linux_block_device_selections_match_the_frozen_cases(self):
        for filesystem in ('ext4', 'xfs', 'exfat', 'ntfs'):
            catalog, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite=f'linux-{filesystem}')
            routes = [row for row in rows if row['id'] == 'V01' and '/device/' in row['key']]
            backends = ('luks', 'luks1', 'veracrypt') if filesystem in ('exfat', 'ntfs') else ('luks', 'veracrypt')
            self.assertEqual({row['key'] for row in routes}, {
                f'{host}/V01/{backend}/{filesystem}/inner/device/mixed/cli/passphrase/aes/default'
                for host in LINUX for backend in backends})
            for row in routes:
                self.assertIn(row['key'], storage_scope_keys(row['host']))
                recipe = catalog['recipes'][row['recipe_sha256']]
                kernel = set() if filesystem == 'ntfs' else {f'kernel.module.{filesystem}'}
                self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt'} | kernel)
                self.assertIs(recipe['parameters']['profile']['physical_device_credit'], False)
                if '/veracrypt/' in row['key']:
                    self.assertIn('device-tcrypt-profile-match', row['assertions'])
                if filesystem == 'ntfs':
                    self.assertIn('native-ntfs-ready', row['assertions'])
                    for phase in ('write', 'append', 'verify'):
                        self.assertIn(f'{phase}-ntfs-unrelated-access-denied', row['assertions'])
                else:
                    self.assertIn(f'reopened-{filesystem}-unrelated-access-denied', row['assertions'])
                self.assertIn(f'{filesystem}-feature-observations-recorded', row['assertions'])

    def test_openbsd_o01_plans_both_native_members_and_a_payload_reopen(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd')
        [row] = [row for row in rows if row['id'] == 'O01']
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(recipe['parameters']['native_profile']['member_count'], 2)
        self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        self.assertLess(row['assertions'].index('written-payload-match'), row['assertions'].index('close-exit'))
        self.assertLess(row['assertions'].index('reopened-original-ffs2-and-members'),
                        row['assertions'].index('reopened-payload-match'))
        self.assertIn('reopen-resources-released', row['assertions'])

    def test_openbsd_o02_requires_both_independent_installed_survivor_routes(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd')
        survivors = {row['key'].split('/')[-1]: row for row in rows if row['id'] == 'O02'}
        self.assertEqual(set(survivors), {'primary-survives', 'secondary-survives'})
        for route, row in survivors.items():
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'openbsd-raid1c-refusal')
            self.assertEqual(recipe['parameters']['survivor'], route)
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            checks = row['assertions']
            self.assertLess(checks.index('ordinary-open-state-preserved'), checks.index('degraded-open-exit'))
            self.assertLess(checks.index('degraded-resources-released'), checks.index('held-member-restored'))
        missing = survivors['secondary-survives']['key']
        partial = [row for row in rows if row['key'] != missing]
        self.assertIn('1 OpenBSD O02 survivor routes, starting with ' + missing, other_qualification_gaps(partial))

    def test_openbsd_o03_freezes_both_refusals_and_checks_preservation(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd')
        [row] = [row for row in rows if row['id'] == 'O03']
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        for label in ('duplicate-member', 'crypto-keyfile'):
            self.assertIn(label, recipe['parameters']['private_diagnostics'])
            self.assertIn(label + '-members-preserved', row['assertions'])
            self.assertIn(label + '-native-state-preserved', row['assertions'])
        self.assertIn('crypto-keyfile-and-destination-preserved', row['assertions'])
        self.assertNotIn('open-exit', row['assertions'])

    def test_dragonfly_y01_luks1_checks_native_profile_and_five_reopened_hashes(self):
        from lurker_lab.suites.storage.storage_commands import storage_cli_command
        from lurker_lab.suites.storage.storage_recipe import storage_case_recipe

        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        [row] = [row for row in rows if row['id'] == 'Y01' and '/luks1/' in row['key']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], storage_case_recipe('dragonflybsd', 'Y01'))
        self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        self.assertIn('created-backend-match', row['assertions'])
        for name in ('bitcoin-pdf', 'ethereum-pdf', 'transformer-pdf', 'page-txt', 'second-txt'):
            self.assertIn('payload-verify-verify-' + name, row['assertions'])
        for phase, kind in (('open-write', 'luks1'), ('open-append', 'auto'), ('open-verify', 'auto')):
            command = storage_cli_command('dragonflybsd', '/usr/local/bin/lurker', phase, '/tmp/image', '/tmp/mnt')
            options = [] if kind == 'auto' else ['--method', kind]
            self.assertEqual(command[1:], ['mount', *options, '/tmp/image', '/tmp/mnt'])

    def test_dragonfly_platform_selection_uses_one_package_cycle_for_its_native_storage_cases(self):
        _, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-platform')
        self.assertEqual([row['id'] for row in rows if row['id'].startswith('Y')],
                         ['Y01', 'Y01', 'Y02', *(['Y04'] * 5), 'Y05', *(['Y06'] * 9), 'Y08'])
        self.assertEqual(sum(row['id'] == 'B04' for row in rows), 1)
        self.assertEqual(sum(row['id'] == 'B05' for row in rows), 1)
        self.assertEqual(sum(row['id'] == 'B06' for row in rows), 1)
        with self.assertRaisesRegex(ValueError, 'requires the DragonFly BSD host'):
            development_catalog(['freebsd'], '1' * 64, self.registered, suite='dragonfly-platform')

    def test_dragonfly_assigned_disk_routes_require_the_matching_file_before_dispatch(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.planning.execution_order import execution_order

        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-device')
        ordered = [row['key'] for row in execution_order(rows, catalog['recipes'])]
        devices = [key for key in ordered if '/inner/device/' in key]
        self.assertEqual(len(devices), 11)
        for key in devices:
            with self.subTest(key=key):
                original = key.replace('/inner/device/', '/inner/file/')
                self.assertLess(ordered.index(original), ordered.index(key))
                selected, plan = candidate_catalog(['dragonflybsd'], '1' * 64, self.registered,
                                                   suites=['dragonfly-device'], cases=[key], reboot_hosts=set())
                file, partition = execution_order(plan, selected['recipes'])
                self.assertEqual((file['key'], file['requires']), (original, []))
                self.assertEqual((partition['key'], partition['requires']), (key, [original]))

    def test_dragonfly_y02_freezes_namespace_and_requires_a_separate_device_route(self):
        _, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-platform')
        _, file_rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        [file] = [row for row in rows if row['id'] == 'Y02']
        self.assertIn(file, file_rows)
        self.assertFalse(any(row['id'] == 'Y05' for row in file_rows))
        checks = file['assertions']
        self.assertLess(checks.index('write-hammer2-data-cluster-stable'), checks.index('namespace-create-file'))
        self.assertLess(checks.index('namespace-phase-complete'), checks.index('write-volume-before-close'))
        self.assertIn('verify-hammer2-data-cluster-stable', checks)
        device = file['key'].replace('/inner/file/', '/inner/device/')
        self.assertIn('1 DragonFly Y02 HAMMER2 routes, starting with ' + device, other_qualification_gaps(rows))
        catalog, partitions = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-device')
        assigned = [row for row in partitions if row['id'] in {'V01', 'Y02'} and '/veracrypt/hammer2/inner/device/' in row['key']]
        self.assertEqual([row['key'] for row in assigned], [device.replace('/Y02/', '/V01/'), device])
        for row in assigned:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-gpt-partition')
            self.assertEqual(required_capabilities(recipe), {'setting.dragonfly.device-mapper'})
            self.assertEqual(row['requires'], [key_for('dragonflybsd', 'B05'),
                                               row['key'].replace('/inner/device/', '/inner/file/')])
            checks = row['assertions']
            self.assertLess(checks.index('assigned-partition-admitted'), checks.index('create-exit'))
            self.assertLess(checks.index('write-hammer2-data-cluster-stable'), checks.index('namespace-create-file'))
            self.assertIn('original-headers-preserved', checks)
        directories = [row for row in partitions if row['id'] == 'V02' and '/device-backed-dir/' in row['key']]
        self.assertEqual({row['key'] for row in directories}, {
            key for key in storage_scope_keys('dragonflybsd') if '/V02/' in key and '/device-backed-dir/' in key
        })
        _, file_directories = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-directory-storage')
        self.assertEqual([row for row in partitions if row['id'] == 'V02' and '/file-backed-dir/' in row['key']],
                         [row for row in file_directories if row['id'] == 'V02'])
        for row in directories:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-gpt-partition')
            self.assertTrue(recipe['parameters']['assigned_partition'])
            checks = row['assertions']
            self.assertLess(checks.index('plain-hammer2-backing'), checks.index('create-exit'))
            self.assertLess(checks.index('verify-detached'), checks.index('plain-hammer2-retired'))

    def test_dragonfly_luks1_partition_requires_the_assignment_and_original_mappings(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-device')
        prefix = 'dragonflybsd/V01/luks1/'
        suffix = '/inner/device/mixed/cli/passphrase/aes/default'
        routes = {row['key']: row for row in rows if row['key'].startswith(prefix) and '/inner/device/' in row['key']}
        expected_routes = {key for key in storage_scope_keys('dragonflybsd') if key.startswith(prefix)}
        self.assertEqual(set(routes), {key for key in expected_routes if key.endswith(suffix)})
        _, file_rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        self.assertFalse(set(routes) & {row['key'] for row in file_rows})
        self.assertEqual(set(routes) | {row['key'] for row in file_rows if row['key'].startswith(prefix)}, expected_routes)
        for row in routes.values():
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-gpt-partition')
            self.assertEqual(recipe['operation'], 'dragonfly-luks1-partition')
            capabilities = {'setting.dragonfly.device-mapper'}
            if recipe['parameters']['filesystem'] in {'ext4', 'exfat', 'ntfs'}:
                capabilities.update({'fuse.device-access', 'setting.dragonfly.stock-fuse'})
            self.assertEqual(required_capabilities(recipe), capabilities)
            self.assertEqual(row['requires'], [key_for('dragonflybsd', 'B05'),
                                               row['key'].replace('/inner/device/', '/inner/file/')])
            expected = ('assigned-partition-admitted', 'create-exit', 'original-luks1-metadata-bound',
                        'write-original-partition-mounted', 'namespace-create-file', 'write-partition-released',
                        'verify-original-partition-mounted', 'bsd-unrelated-access-denied',
                        'verify-partition-released', 'native-inventory-restored', 'cleanup-complete')
            positions = [row['assertions'].index(check) for check in expected]
            self.assertEqual(sorted(positions), positions)

    def test_dragonfly_veracrypt_ufs1_runs_on_both_sources_in_one_package_cycle(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-device')
        routes = [row for row in rows if row['id'] == 'V01' and '/veracrypt/ufs1/' in row['key']]
        self.assertEqual({row['key'] for row in routes}, {
            key for key in storage_scope_keys('dragonflybsd') if '/V01/veracrypt/ufs1/' in key
        })
        self.assertEqual(sum(row['id'] == 'B04' for row in rows), 1)
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            assigned = '/device/' in row['key']
            self.assertEqual(recipe['parameters'].get('assigned_partition', False), assigned)
            self.assertEqual(recipe['parameters']['filesystem_option'], 'ufs1')
            steps = row['assertions']
            self.assertEqual('assigned-partition-admitted' in steps, assigned)
            self.assertIn('verify-original-ufs1-mount', steps)
            self.assertNotIn('verify-hammer2-data-cluster-stable', steps)
            self.assertLess(steps.index('verify-original-ufs1-mount'), steps.index('original-headers-preserved'))

    def test_dragonfly_veracrypt_file_and_partition_selections_cover_all_storage_profiles(self):
        catalog, device = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='dragonfly-device')
        _, files = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        prefix = 'dragonflybsd/V01/veracrypt/'
        self.assertEqual({row['key'] for row in device + files if row['key'].startswith(prefix)},
                         {key for key in storage_scope_keys('dragonflybsd') if key.startswith(prefix)})
        for row in device:
            parts = row['key'].split('/')
            if not row['key'].startswith(prefix) or parts[3] not in {'ext4', 'exfat', 'ntfs'}:
                continue
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse',
                                                              'setting.dragonfly.device-mapper'})
            self.assertEqual(parts[5] == 'device', recipe['parameters'].get('assigned_partition', False))
            self.assertIn('verify-original-' + parts[3] + '-mount', row['assertions'])
            self.assertIn('verify-released', row['assertions'])

    def test_dragonfly_y01_veracrypt_requires_its_original_native_profile_and_payload(self):
        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        [row] = [row for row in rows if row['id'] == 'Y01' and '/veracrypt/' in row['key']]
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(required_capabilities(recipe), {'setting.dragonfly.device-mapper'})
        self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        self.assertEqual(recipe['parameters']['native_profile']['iterations'], 500_000)
        checks = row['assertions']
        self.assertLess(checks.index('native-encryption-profile-match'), checks.index('write-exit'))
        self.assertLess(checks.index('append-released'), checks.index('verify-original-hammer2-mount'))
        for name in ('bitcoin-pdf', 'ethereum-pdf', 'transformer-pdf', 'page-txt', 'second-txt'):
            self.assertIn('payload-verify-verify-' + name, checks)
        partial = [other for other in rows if other != row]
        self.assertIn('1 DragonFly Y01 file routes, starting with ' + row['key'], other_qualification_gaps(partial))

    def test_dragonfly_go_replacement_requires_the_installed_control_and_native_fuse(self):
        from pathlib import Path
        from lurker_lab.suites.dragonfly.dragonfly_go_replacement import CHECKS, replacement_receipt

        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-directory-storage')
        [row] = [row for row in rows if row['id'] == 'Y05']
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse'})
        self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
        names = ('bin/lurker', 'bin/lurker-helper', 'libexec/lurker/backends/gocryptfs',
                 'libexec/lurker/backends/lurker-dragonfly-native')
        files = {'usr/local/' + name: {'sha256': '1' * 64} for name in names}
        commit = '2' * 40
        root = Path('/tmp/lurker/lurker-control')
        report = {'manifest': {'source': commit, 'sha256': dict.fromkeys(names, '1' * 64)}, 'prefix': '/usr/local',
                  'status': 'passed', 'fixture': str(root / 'lg-recover-abcdef123456'),
                  'checks': [{'name': name, 'passed': True} for name in CHECKS],
                  'source_replacement_fsid': '0123456789abcdef', 'target_replacement_fsid': 'abcdef0123456789'}
        self.assertTrue(replacement_receipt(report, root, commit, files)['valid'])
        self.assertFalse(replacement_receipt(report | {'target_replacement_fsid': '0' * 16}, root, commit, files)['valid'])
        self.assertFalse(replacement_receipt(report | {'checks': report['checks'][:-1]}, root, commit, files)['valid'])

    def test_dragonfly_fat32_exchange_is_selected_with_installed_file_storage(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from lurker_lab.suites.dragonfly.dragonfly_fat32_case import administrator_fat32_source

        catalog, rows = development_catalog(['dragonflybsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        [row] = [row for row in rows if row['id'] == 'Y08']
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(recipe['parameters'], {'size_gb': '0.25390625', 'minimum_cluster_bytes': 4096})
        self.assertEqual(required_capabilities(recipe), {'setting.dragonfly.device-mapper'})
        self.assertIn('reopen-native-fat32-match', row['assertions'])
        self.assertIn('reopen-released', row['assertions'])
        source = administrator_fat32_source()
        compile(source, '<dragonfly-fat32-observer>', 'exec')
        namespace = {}
        exec(source.rsplit('\ntry:\n', 1)[0], namespace)
        with TemporaryDirectory() as directory:
            archive = Path(directory) / 'suite.zip'
            archive.write_bytes(b'frozen archive bytes')
            self.assertEqual(namespace['bounded_regular_file'](archive, 32), b'frozen archive bytes')

        [row] = [row for row in rows if row['id'] == 'V01' and '/fat32/' in row['key']]
        self.assertIn(row['key'], storage_scope_keys('dragonflybsd'))
        lifecycle = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(lifecycle['parameters']['filesystem_option'], 'fat32')
        self.assertEqual(required_capabilities(lifecycle), {'setting.dragonfly.device-mapper'})
        self.assertEqual(required_tools(lifecycle), {'python', 'cc'})
        checks = row['assertions']
        self.assertLess(checks.index('write-original-fat32-mount'), checks.index('namespace-move-file-between-parents'))
        self.assertLess(checks.index('verify-original-fat32-mount'), checks.index('bsd-unrelated-access-denied'))
        self.assertLess(checks.index('verify-released'), checks.index('original-headers-preserved'))
        source = administrator_fat32_source('V01')
        compile(source, '<dragonfly-fat32-lifecycle-observer>', 'exec')
        self.assertIn("CASE_ID='V01'", source)

    def test_mac_worker_loss_requires_the_installed_candidate_and_private_apfs_image(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, self.registered, suite='macos-preferences')
        losses = [row for row in rows if row['id'] == 'R03']
        self.assertEqual({row['key'] for row in losses}, set(bsd_macos_worker_loss_keys('macos')))
        self.assertEqual({row['key'].split('/')[2] for row in losses}, {'cryfs', 'gocryptfs', 'cryptomator'})
        for row in losses:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
            self.assertEqual(required_capabilities(recipe), {'macos.fuse-t-installation'})
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            self.assertTrue(row['key'].endswith('/default'))
            self.assertEqual(recipe['operation'], 'macos-directory-storage')
            self.assertEqual(recipe['parameters']['filesystem'], 'apfs')
            checks = row['assertions']
            self.assertLess(checks.index('plain-apfs-image-admitted'), checks.index('create-exit'))
            self.assertLess(checks.index('fault-target-exited'), checks.index('fault-close-reported'))
            self.assertLess(checks.index('fault-session-removed'), checks.index('append-exit'))
            self.assertEqual(checks[-3:], ['apfs-backing-retired', 'installed-source-unchanged', 'cleanup-complete'])

    def test_directory_metadata_selects_the_default_backing_for_each_reader(self):
        hosts = sorted(DIRECTORY_METADATA_HOSTS)
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='directory-metadata')
        self.assertEqual(catalog['kind'], 'directory-metadata-pilot')
        profiles = [row for row in rows if row['id'] == 'V09']
        self.assertEqual(len(profiles), 3 * (len(hosts) - 2) + 4)
        for host in hosts:
            backends = {'cryfs'} if host in {'netbsd', 'openbsd'} else {'cryfs', 'gocryptfs', 'cryptomator'}
            if host == 'freebsd':
                backends.add('pefs')
            expected = {key for key in metadata_scope_keys(host) if key.split('/')[2] in backends}
            self.assertEqual({row['key'] for row in profiles if row['host'] == host}, expected)
        for row in profiles:
            if '/cryfs/' in row['key']:
                frozen = catalog['recipes'][row['recipe_sha256']]
                if row['host'] in {'openbsd', 'dragonflybsd'}:
                    self.assertEqual(frozen['parameters']['cryfs_metadata'],
                                     {'cipher': 'aes-256-gcm', 'filesystem_version': '0.10', 'block_size': 16384})
                    self.assertIn('file.cms-shared', required_capabilities(frozen))
                    continue
                diagnostics = frozen['parameters']['private_diagnostics']['cryfs-profile']
                self.assertEqual(set(diagnostics), {'filesystem-version', 'cipher', 'block-size'})
                self.assertEqual(output_options(True, diagnostics)['diagnostics'], diagnostics)
                self.assertLess(row['assertions'].index('cryfs-profile-exit'), row['assertions'].index('native-create-profile-match'))
        _, linux = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-directory')
        self.assertEqual([row for row in profiles if row['host'] in LINUX], [row for row in linux if row['id'] == 'V09'])

    def test_native_filesystem_pilots_use_the_same_directory_lifecycle(self):
        hosts = ['fedora']
        _, combined = development_catalog(hosts, '1' * 64, self.registered, suite='linux-directory')
        for filesystem in ('ntfs', 'exfat', 'hammer2', 'zfs', 'apfs'):
            with self.subTest(filesystem=filesystem):
                _, rows = development_catalog(hosts, '1' * 64, self.registered, suite=f'linux-{filesystem}')
                routes = [row for row in rows if row['id'] == 'V02']
                self.assertEqual(len(routes), 3)
                self.assertEqual(routes, [row for row in combined if row['id'] == 'V02' and f'/{filesystem}/' in row['key']])

    def test_bsd_directory_wrong_passphrase_checks_default_backings_and_reopens(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        _, rows = development_catalog(hosts, '1' * 64, self.registered, suite='storage-options')
        routes = [row for row in rows if row['id'] == 'V04' and '/file-backed-dir/' in row['key']]
        self.assertEqual(len(routes), 9)
        for host in hosts:
            expected = {key for key in refusal_scope_keys(host) if '/V04/' in key and '/file-backed-dir/' in key}
            self.assertEqual({row['key'] for row in routes if row['host'] == host}, expected)
        for route in routes:
            checks = route['assertions']
            self.assertLess(checks.index('first-detached'), checks.index('wrong-exit'))
            self.assertLess(checks.index('wrong-native-resources-absent'), checks.index('second-preferences-match'))
            self.assertIn('native-inventory-restored', checks)

    def test_bsd_file_passphrase_refusals_keep_the_closed_vault_before_reopen(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        _, rows = development_catalog(hosts, '1' * 64, self.registered, suite='storage-options')
        routes = [row for row in rows if row['id'] == 'V04' and '/inner/file/' in row['key']
                  and row['key'].split('/')[2] not in {'veracrypt', 'raid1c'}]
        self.assertEqual({row['key'] for row in routes}, {
            'dragonflybsd/V04/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default',
            'freebsd/V04/geli/ufs2/inner/file/mixed/cli/passphrase/aes/default',
            'netbsd/V04/cgd/ufs2/inner/file/mixed/cli/passphrase/aes/default',
            'openbsd/V04/softraid/ufs2/inner/file/mixed/cli/passphrase/aes/default',
        })
        for route in routes:
            self.assertIn(route['key'], refusal_scope_keys(route['host']))
            checks = route['assertions']
            self.assertLess(checks.index('close-write-native-resources-released'), checks.index('wrong-passphrase-refused'))
            self.assertLess(checks.index('wrong-passphrase-ciphertext-stable'), checks.index('open-append-completed'))
        raid1c, = (row for row in rows if row['id'] == 'V04' and '/raid1c/' in row['key'])
        self.assertIn(raid1c['key'], refusal_scope_keys('openbsd'))
        self.assertLess(raid1c['assertions'].index('native-resources-released'),
                        raid1c['assertions'].index('wrong-passphrase-refused'))
        self.assertLess(raid1c['assertions'].index('wrong-passphrase-members-preserved'),
                        raid1c['assertions'].index('reopened-payload-match'))
        vera = [row for row in rows if row['id'] == 'V04' and '/veracrypt/' in row['key']]
        self.assertEqual({row['host'] for row in vera}, {'dragonflybsd', 'freebsd', 'openbsd'})
        for row in vera:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            checks = row['assertions']
            self.assertLess(checks.index('write-released'), checks.index('wrong-passphrase-refused'))
            self.assertLess(checks.index('wrong-ciphertext-unchanged'), checks.index('verify-native-filesystem-match'))

    def test_focused_bsd_file_refusals_use_the_same_recipes_and_omit_directory_cases(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        _, combined = development_catalog(hosts, '1' * 64, self.registered, suite='storage-options')
        catalog, focused = development_catalog(hosts, '1' * 64, self.registered, suite='bsd-file-refusals')
        self.assertEqual(catalog['kind'], 'bsd-file-refusals-pilot')
        cases = [row for row in focused if row['id'].startswith('V')]
        self.assertEqual(len(cases), 32)
        self.assertEqual(cases, [row for row in combined if row['id'] in {'V04', 'V05', 'V06', 'V07'} and '/inner/file/' in row['key']])
        duplicate = [row for row in cases if row['id'] == 'V05']
        self.assertEqual({row['host'] for row in duplicate}, set(hosts))
        duplicate_assertions = {'veracrypt': 'duplicate-hardlink-source-stable',
                                'raid1c': 'duplicate-peer-hardlink-source-stable'}
        for row in duplicate:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            backend = row['key'].split('/')[2]
            self.assertIn(duplicate_assertions.get(backend, 'duplicate-hardlink-original-mount-stable'), row['assertions'])
            if backend == 'raid1c':
                self.assertIn('duplicate-primary-hardlink-source-stable', row['assertions'])
            self.assertIn('duplicate-leaves-retired', row['assertions'])
        busy = [row for row in cases if row['id'] == 'V06']
        self.assertEqual({row['host'] for row in busy}, set(hosts))
        busy_assertions = {'veracrypt': 'busy-mount-and-payload-stable', 'raid1c': 'busy-original-mount-and-members'}
        for row in busy:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            backend = row['key'].split('/')[2]
            self.assertIn(busy_assertions.get(backend, 'busy-close-native-storage-unchanged'), row['assertions'])
            self.assertNotIn('configured-source-protected', row['assertions'])
        with self.assertRaisesRegex(ValueError, 'requires native BSD hosts'):
            development_catalog(['debian'], '1' * 64, self.registered, suite='bsd-file-refusals')

    def test_netbsd_wedge_selection_keeps_the_native_device_recipes_and_base_cycle(self):
        _, platform = development_catalog(['netbsd'], '1' * 64, self.registered, suite='netbsd')
        _, wedge = development_catalog(['netbsd'], '1' * 64, self.registered, suite='netbsd-wedge')
        self.assertEqual([row for row in wedge if row['id'] in {'N02', 'V01'} and '/inner/device/' in row['key']],
                         [row for row in platform if row['id'] in {'N02', 'V01'}])
        self.assertEqual({row['key'].split('/')[3] for row in wedge if '/V01/cgd/' in row['key'] and '/inner/file/' in row['key']},
                         {'fat32', 'ntfs', 'hammer2', 'ext4', 'exfat', 'zfs'})
        _, files = development_catalog(['netbsd'], '1' * 64, self.registered, suite='bsd-file-storage')
        self.assertEqual({row['key'] for row in wedge + files if row['id'] == 'V01'},
                         {key for key in storage_scope_keys('netbsd') if '/V01/cgd/' in key})
        self.assertEqual({row['id'] for row in wedge}, {'B01', 'B02', 'B03', 'B04', 'B05', 'B06', 'E01', 'S01', 'N02', 'V01'})
        with self.assertRaisesRegex(ValueError, 'requires the NetBSD host'):
            development_catalog(['freebsd'], '1' * 64, self.registered, suite='netbsd-wedge')

    def test_openbsd_crypto_on_assigned_disks_uses_the_full_storage_workload(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd-device-storage')
        routes = [row for row in rows if row['id'] == 'V01' and '/softraid/' in row['key']]
        self.assertEqual({row['key'] for row in routes}, {
            key for key in storage_scope_keys('openbsd') if '/V01/softraid/' in key and '/inner/device/' in key})
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-openbsd-whole-disk')
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            checks = row['assertions']
            self.assertLess(checks.index('assigned-whole-disk-ready'), checks.index('create-exit'))
            self.assertLess(checks.index('namespace-move-file-between-parents'), checks.index('write-native-mapping-released'))
            self.assertLess(checks.index('bsd-unrelated-access-denied'), checks.index('verify-identity-before-close'))
            self.assertEqual(checks[-2:], ['native-inventory-restored', 'cleanup-complete'])

    def test_openbsd_raid1c_on_assigned_disks_verifies_the_descriptor_and_both_members(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd-device-storage')
        routes = [row for row in rows if row['id'] == 'V01' and '/raid1c/' in row['key']]
        self.assertEqual({row['key'] for row in routes}, {
            key for key in storage_scope_keys('openbsd') if '/V01/raid1c/' in key and '/inner/device/' in key})
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-openbsd-whole-disk-pair')
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            checks = row['assertions']
            self.assertLess(checks.index('assigned-whole-disk-ready'), checks.index('create-exit'))
            self.assertLess(checks.index('physical-mirror-descriptor-bound'), checks.index('write-original-disk-mounted'))
            self.assertLess(checks.index('bsd-unrelated-access-denied'), checks.index('verify-identity-before-close'))
            self.assertEqual(checks[-2:], ['native-inventory-restored', 'cleanup-complete'])

    def test_openbsd_veracrypt_on_assigned_partitions_uses_the_native_workload(self):
        catalog, rows = development_catalog(['openbsd'], '1' * 64, self.registered, suite='openbsd-device-storage')
        routes = [row for row in rows if row['id'] == 'V01' and '/veracrypt/' in row['key']]
        self.assertEqual({row['key'] for row in routes}, {
            key for key in storage_scope_keys('openbsd') if '/V01/veracrypt/' in key and '/inner/device/' in key})
        for row in routes:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['fixture'], 'assigned-gpt-partition')
            self.assertTrue(recipe['parameters']['assigned_partition'])
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            checks = row['assertions']
            self.assertLess(checks.index('assigned-partition-admitted'), checks.index('create-exit'))
            self.assertLess(checks.index('native-encryption-profile-match'), checks.index('namespace-move-file-between-parents'))
            self.assertLess(checks.index('bsd-unrelated-access-denied'), checks.index('verify-released'))
            self.assertLess(checks.index('verify-released'), checks.index('original-headers-preserved'))

    def test_bsd_default_file_lifecycle_checks_access_and_native_features_before_close(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='bsd-file-storage')
        self.assertEqual(catalog['kind'], 'bsd-file-storage-pilot')
        routes = [row for row in rows if row['id'] == 'V01']
        self.assertEqual({row['host'] for row in routes}, set(hosts))
        self.assertEqual(len(routes), len(hosts) + 45)
        self.assertEqual({row['key'].split('/')[3] for row in routes if row['key'].startswith('freebsd/V01/veracrypt/')},
                         {'ufs1', 'ufs2', 'ext4', 'hammer2', 'exfat', 'ntfs', 'zfs', 'xfs', 'btrfs'})
        self.assertEqual({row['key'].split('/')[3] for row in routes if row['key'].startswith('freebsd/V01/geli/')},
                         {'ufs1', 'ufs2', 'ext4', 'hammer2', 'exfat', 'ntfs', 'zfs', 'xfs', 'btrfs'})
        for row in routes:
            self.assertIn(row['key'], storage_scope_keys(row['host']))
            steps = row['assertions']
            if row['key'].startswith('freebsd/V01/geli/ext4/'):
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'ext2fs')
                create = storage_cli_command('freebsd', '/usr/local/bin/lurker', 'create', '/tmp/image', '/tmp/mnt', filesystem='ext4')
                self.assertEqual(create[1:], ['create', '--method', 'geli', '--filesystem', 'ext4', '/tmp/image', '--size=512MiB'])
            if row['key'].startswith(('freebsd/V01/geli/exfat/', 'freebsd/V01/geli/ntfs/')):
                recipe = catalog['recipes'][row['recipe_sha256']]
                filesystem = row['key'].split('/')[3]
                self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'fusefs')
                self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
                self.assertNotIn('ntfs-prerequisites-ready', steps)
                create = storage_cli_command('freebsd', '/usr/local/bin/lurker', 'create', '/tmp/image', '/tmp/mnt',
                                             filesystem=filesystem)
                self.assertEqual(create[1:6], ['create', '--method', 'geli', '--filesystem', filesystem])
            if row['key'].startswith('netbsd/V01/cgd/ufs1/'):
                parameters = catalog['recipes'][row['recipe_sha256']]['parameters']
                self.assertEqual(parameters['filesystem_option'], 'ufs1')
                self.assertEqual(parameters['profile']['native_filesystem'], 'ffs')
            if row['key'].startswith('netbsd/V01/cgd/ntfs/'):
                parameters = catalog['recipes'][row['recipe_sha256']]['parameters']
                self.assertEqual(parameters['filesystem_option'], 'ntfs')
                self.assertEqual(parameters['profile']['native_filesystem'], 'puffs|perfuse|fuseblk')
                self.assertLess(steps.index('ntfs-prerequisites-ready'), steps.index('create-completed'))
                self.assertIn('namespace-move-file-between-parents', steps)
            if row['key'].startswith('netbsd/V01/cgd/fat32/'):
                parameters = catalog['recipes'][row['recipe_sha256']]['parameters']
                self.assertEqual(parameters['filesystem_option'], 'fat32')
                self.assertEqual(parameters['profile']['native_filesystem'], 'msdos')
                create = storage_cli_command('netbsd', '/usr/pkg/bin/lurker', 'create', '/tmp/image', '/tmp/mnt', filesystem='fat32')
                self.assertEqual(create[1:6], ['create', '--method', 'cgd', '--filesystem', 'fat32'])
                self.assertIn('open-verify-source-chain-match', steps)
            if row['key'].startswith('netbsd/V01/cgd/hammer2/'):
                parameters = catalog['recipes'][row['recipe_sha256']]['parameters']
                profile = parameters['profile']
                self.assertEqual((profile['native_filesystem'], profile['source_bytes']), ('hammer2', 1032 * 1024**2))
                create = storage_cli_command('netbsd', '/usr/pkg/bin/lurker', 'create', '/tmp/image', '/tmp/mnt',
                                             filesystem='hammer2')
                self.assertEqual(create[1:], ['create', '--method', 'cgd', '--filesystem', 'hammer2', '/tmp/image', '--size=1.0078125GiB'])
                self.assertEqual(create[-1], f"--size={profile['size_gb']}GiB")
                self.assertIn('open-verify-source-chain-match', steps)
            if row['key'].startswith(('netbsd/V01/cgd/ext4/', 'netbsd/V01/cgd/exfat/')):
                filesystem = row['key'].split('/')[3]
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'puffs')
                self.assertEqual(required_capabilities(recipe), {'host.netbsd-fuse'})
                create = storage_cli_command('netbsd', '/usr/pkg/bin/lurker', 'create', '/tmp/image', '/tmp/mnt', filesystem=filesystem)
                self.assertEqual(create[1:], ['create', '--method', 'cgd', '--filesystem', filesystem, '/tmp/image', '--size=512MiB'])
                self.assertIn('open-verify-source-chain-match', steps)
            if row['key'].startswith('netbsd/V01/cgd/zfs/'):
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'zfs')
                create = storage_cli_command('netbsd', '/usr/pkg/bin/lurker', 'create', '/tmp/image', '/tmp/mnt', filesystem='zfs')
                self.assertEqual(create[1:], ['create', '--method', 'cgd', '--filesystem', 'zfs', '/tmp/image', '--size=512MiB'])
                self.assertIn('open-verify-source-chain-match', steps)
            if row['key'].startswith('dragonflybsd/V01/luks1/hammer2/'):
                parameters = catalog['recipes'][row['recipe_sha256']]['parameters']
                self.assertEqual(parameters['filesystem_option'], 'hammer2')
                self.assertEqual(parameters['profile']['native_filesystem'], 'hammer2')
            if row['key'].startswith(('dragonflybsd/V01/luks1/ext4/', 'dragonflybsd/V01/luks1/exfat/',
                                      'dragonflybsd/V01/luks1/ntfs/')):
                filesystem = row['key'].split('/')[3]
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['profile']['native_filesystem'], 'fuse')
                self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse',
                                                                  'setting.dragonfly.device-mapper'})
                create = storage_cli_command('dragonflybsd', '/usr/local/bin/lurker', 'create', '/tmp/image', '/tmp/mnt',
                                             filesystem=filesystem)
                self.assertEqual(create[1:], ['create', '--method', 'luks1', '--filesystem', filesystem, '/tmp/image', '--size=512MiB'])
                self.assertNotIn('ntfs-prerequisites-ready', steps)
                create = storage_cli_command('dragonflybsd', '/usr/local/bin/lurker', 'create', '/tmp/image', '/tmp/mnt',
                                             filesystem='hammer2')
                self.assertEqual(create[1:6], ['create', '--method', 'luks1', '--filesystem', 'hammer2'])
                self.assertIn('open-verify-source-chain-match', steps)
            if row['host'] == 'freebsd' and row['key'].split('/')[3] in {'xfs', 'btrfs'}:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(required_capabilities(recipe), {'host.freebsd-guardian', 'fuse.device-access'})
                self.assertEqual(required_tools(recipe), {'python', 'cc'})
                self.assertLess(steps.index('write-original-guardian-mount'), steps.index('native-encryption-profile-match'))
                self.assertLess(steps.index('namespace-move-file-between-parents'), steps.index('write-guardian-close-proven'))
                self.assertLess(steps.index('payload-verify-phase-complete'), steps.index('bsd-owner-access'))
                close = 'verify-guardian-close-proven'
            elif '/raid1c/' in row['key']:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(required_tools(recipe), {'python', 'cc'})
                self.assertEqual([key.split('/')[1] for key in row['requires']], ['B05'])
                self.assertEqual(recipe['parameters']['filesystem'], row['key'].split('/')[3])
                self.assertLess(steps.index('pinned-inputs-match'), steps.index('created-members-and-descriptor'))
                self.assertLess(steps.index('write-original-filesystem-and-members'), steps.index('namespace-move-file-between-parents'))
                self.assertLess(steps.index('payload-verify-phase-complete'), steps.index('bsd-owner-access'))
                self.assertLess(steps.index('verify-resources-released'), steps.index('native-profiles-stable'))
                close = 'verify-close-exit'
            elif '/veracrypt/' in row['key']:
                filesystem = row['key'].split('/')[3]
                if filesystem in {'ufs1', 'exfat', 'ntfs'}:
                    self.assertEqual(catalog['recipes'][row['recipe_sha256']]['parameters']['filesystem_option'], filesystem)
                    self.assertIn(f'verify-original-{filesystem}-mount', steps)
                self.assertIn('native-encryption-profile-match', steps)
                self.assertIn('namespace-protected-before', steps)
                self.assertLess(steps.index('payload-verify-phase-complete'), steps.index('bsd-owner-access'))
                close = 'verify-close-exit'
            else:
                self.assertLess(steps.index('payload-verify-source-chain-stable'), steps.index('bsd-owner-access'))
                close = 'close-verify-completed'
            self.assertLess(steps.index('bsd-unrelated-access-denied'), steps.index('bsd-filesystem-features-recorded'))
            self.assertLess(steps.index('bsd-filesystem-features-recorded'), steps.index(close))

    def test_bsd_directory_lifecycle_uses_the_assigned_native_backings_and_ordered_payload(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='bsd-directory-storage')
        self.assertEqual(catalog['kind'], 'bsd-directory-storage-pilot')
        routes = [row for row in rows if row['id'] == 'V02']
        self.assertEqual({host: sum(row['host'] == host for row in routes) for host in hosts},
                         {'dragonflybsd': 15, 'freebsd': 26, 'netbsd': 6, 'openbsd': 3})
        self.assertEqual({row['key'] for row in routes if row['host'] == 'freebsd'}, {
            key for key in storage_scope_keys('freebsd') if '/V02/' in key
            and key.split('/')[3] in {'ufs1', 'ufs2', 'ext4', 'hammer2', 'zfs', 'exfat', 'ntfs'}
        })
        self.assertEqual({row['key'] for row in routes if row['host'] == 'dragonflybsd'}, {
            key for key in storage_scope_keys('dragonflybsd') if '/V02/' in key and '/file-backed-dir/' in key
            and key.split('/')[3] in {'ufs1', 'hammer2', 'exfat', 'ext4', 'ntfs'}
        })
        [netbsd_ntfs] = [row for row in routes if row['host'] == 'netbsd' and '/ntfs/' in row['key']]
        ntfs_recipe = catalog['recipes'][netbsd_ntfs['recipe_sha256']]
        self.assertEqual(ntfs_recipe['parameters']['filesystem'], 'ntfs')
        self.assertEqual(required_capabilities(ntfs_recipe), {'host.netbsd-fuse'})
        self.assertLess(netbsd_ntfs['assertions'].index('ntfs-prerequisites-ready'),
                        netbsd_ntfs['assertions'].index('plain-ntfs-backing'))
        [netbsd_ext4] = [row for row in routes if row['host'] == 'netbsd' and '/ext4/' in row['key']]
        ext4_recipe = catalog['recipes'][netbsd_ext4['recipe_sha256']]
        self.assertEqual(ext4_recipe['parameters']['filesystem'], 'ext4')
        self.assertEqual(required_capabilities(ext4_recipe), {'host.netbsd-fuse'})
        self.assertIn('plain-ext4-backing', netbsd_ext4['assertions'])
        self.assertIn('plain-ext4-retired', netbsd_ext4['assertions'])
        self.assertNotIn('ntfs-prerequisites-ready', netbsd_ext4['assertions'])
        [netbsd_hammer2] = [row for row in routes if row['host'] == 'netbsd' and '/hammer2/' in row['key']]
        hammer2_recipe = catalog['recipes'][netbsd_hammer2['recipe_sha256']]
        self.assertEqual(hammer2_recipe['parameters']['filesystem'], 'hammer2')
        self.assertEqual(required_capabilities(hammer2_recipe), {'host.netbsd-fuse'})
        self.assertIn('plain-hammer2-backing', netbsd_hammer2['assertions'])
        self.assertIn('plain-hammer2-retired', netbsd_hammer2['assertions'])
        [netbsd_zfs] = [row for row in routes if row['host'] == 'netbsd' and '/zfs/' in row['key']]
        zfs_recipe = catalog['recipes'][netbsd_zfs['recipe_sha256']]
        self.assertEqual(zfs_recipe['parameters']['filesystem'], 'zfs')
        self.assertEqual(required_capabilities(zfs_recipe), {'host.netbsd-fuse'})
        self.assertIn('plain-zfs-backing', netbsd_zfs['assertions'])
        self.assertIn('plain-zfs-retired', netbsd_zfs['assertions'])
        [openbsd_ntfs] = [row for row in routes if row['host'] == 'openbsd' and '/ntfs/' in row['key']]
        openbsd_recipe = catalog['recipes'][openbsd_ntfs['recipe_sha256']]
        self.assertEqual(openbsd_recipe['parameters']['filesystem'], 'ntfs')
        self.assertEqual([key.split('/')[1] for key in openbsd_ntfs['requires']], ['B05'])
        self.assertIn('plain-ntfs-backing', openbsd_ntfs['assertions'])
        self.assertIn('plain-ntfs-retired', openbsd_ntfs['assertions'])
        for row in routes:
            self.assertIn(row['key'], storage_scope_keys(row['host']))
            steps = row['assertions']
            if row['host'] in {'dragonflybsd', 'openbsd'} and '/ufs1/' in row['key']:
                self.assertEqual(catalog['recipes'][row['recipe_sha256']]['parameters']['filesystem'], 'ufs1')
                self.assertIn('plain-ufs1-backing', steps)
                self.assertIn('plain-ufs1-retired', steps)
            if row['host'] == 'dragonflybsd' and (filesystem := row['key'].split('/')[3]) in {'exfat', 'ext4', 'ntfs'}:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['filesystem'], filesystem)
                self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'setting.dragonfly.stock-fuse'})
                self.assertIn(f'plain-{filesystem}-backing', steps)
                self.assertIn(f'plain-{filesystem}-retired', steps)
            if row['host'] == 'freebsd' and (filesystem := row['key'].split('/')[3]) in {'exfat', 'ntfs'}:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['filesystem'], filesystem)
                self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
                self.assertIn(f'plain-{filesystem}-backing', steps)
                self.assertIn(f'plain-{filesystem}-retired', steps)
            if row['host'] == 'freebsd' and (filesystem := row['key'].split('/')[3]) in {'ext4', 'hammer2', 'zfs'}:
                recipe = catalog['recipes'][row['recipe_sha256']]
                self.assertEqual(recipe['parameters']['filesystem'], filesystem)
                capabilities = set() if recipe['parameters']['backend'] == 'pefs' else {'fuse.device-access'}
                self.assertEqual(required_capabilities(recipe), capabilities)
                self.assertIn(f'plain-{filesystem}-backing', steps)
                self.assertIn(f'plain-{filesystem}-retired', steps)
            self.assertLess(steps.index('write-payload-phase-complete'), steps.index('namespace-payload-protected-before'))
            self.assertLess(steps.index('verify-payload-phase-complete'), steps.index('directory-unrelated-access-denied'))
            self.assertLess(steps.index('directory-feature-observations-recorded'), steps.index('verify-close-exit'))

    def test_registered_bsd_file_cases_enter_the_default_native_fixture(self):
        families = ((DragonFlyStorageFixture, 'dragonflybsd', 'DragonFly', 'x86_64', '/usr/local/bin/sudo', ('V01', 'V04', 'V05', 'V06')),
                    (NetBSDStorageFixture, 'netbsd', 'NetBSD', 'amd64', '/usr/pkg/bin/sudo', ('V01', 'V04', 'V05', 'V06')),
                    (OpenBSDStorageFixture, 'openbsd', 'OpenBSD', 'amd64', '/usr/local/bin/sudo', ('V01', 'V04', 'V05', 'V06', 'V09')))
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            targets = work / 'mapper.log'
            targets.write_text('crypt v1\nlinear v1\n')
            for kind, host, system, machine, sudo, identifiers in families:
                identity = SimpleNamespace(host_id=host, system=system, machine='machine', boot='boot', uid=os.getuid(), sudo=sudo)
                owner = {'uid': identity.uid, 'host_id': host, 'machine': identity.machine, 'boot': identity.boot}
                inputs = SimpleNamespace(tools={'cc': '/usr/bin/cc'})
                module = kind.__module__
                with (patch('platform.system', return_value=system), patch('platform.machine', return_value=machine),
                      patch(module + '.administrator_python', return_value='/usr/bin/python3'),
                      patch(module + '.root_path', create=True, side_effect=lambda path, *, single: Path(path)),
                      patch(module + '.case_mount_probe', create=True, return_value=({}, Mock())),
                      patch(module + '.compile_mount_probe', create=True, return_value={}),
                      patch(module + '.NativeMountProbe', create=True, return_value=Mock())):
                    for identifier in identifiers:
                        with self.subTest(host=host, identifier=identifier):
                            recipe = storage_case_recipe(host, identifier)
                            case = SimpleNamespace(recipe=recipe, planned={'key': recipe['key']}, plan_sha256='1' * 64,
                                                   status='PASS', retained=[], work=work, guard=Mock(), add_evidence=Mock(),
                                                   operation=Mock(return_value={'status': 'completed', 'exit': 0, 'log': str(targets)}))
                            fixture = kind(case, inputs, identity, {}, owner)
                            self.assertFalse(fixture.configured_close)
                            self.assertEqual(fixture.owner, owner)
                            case.planned['key'] = 'different-route'
                            with self.assertRaises(ValueError):
                                kind(case, inputs, identity, {}, owner)

    def test_bsd_directory_duplicate_opens_preserve_the_original_mount_and_payload(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        _, rows = development_catalog(hosts, '1' * 64, self.registered, suite='storage-options')
        routes = [row for row in rows if row['id'] == 'V05' and '/file-backed-dir/' in row['key']]
        self.assertEqual(len(routes), 9)
        for host in hosts:
            expected = {key for key in refusal_scope_keys(host) if '/V05/' in key and '/file-backed-dir/' in key}
            self.assertEqual({row['key'] for row in routes if row['host'] == host}, expected)
        for route in routes:
            checks = route['assertions']
            self.assertLess(checks.index('first-preferences-match'), checks.index('same-source-exit'))
            self.assertLess(checks.index('same-source-payload-unchanged'), checks.index('alias-source-exit'))
            self.assertLess(checks.index('alias-source-payload-unchanged'), checks.index('first-close-exit'))
            self.assertIn('native-inventory-restored', checks)

    def test_bsd_directory_busy_close_releases_the_consumer_before_reopen(self):
        hosts = ['dragonflybsd', 'freebsd', 'netbsd', 'openbsd']
        catalog, rows = development_catalog(hosts, '1' * 64, self.registered, suite='storage-options')
        routes = [row for row in rows if row['id'] == 'V06' and '/file-backed-dir/' in row['key']]
        self.assertEqual(len(routes), 9)
        for host in hosts:
            expected = {key for key in refusal_scope_keys(host) if '/V06/' in key and '/file-backed-dir/' in key}
            self.assertEqual({row['key'] for row in routes if row['host'] == host}, expected)
        for route in routes:
            checks = route['assertions']
            self.assertLess(checks.index('busy-consumer-admitted'), checks.index('busy-exit'))
            self.assertLess(checks.index('busy-payload-unchanged'), checks.index('busy-consumer-released'))
            self.assertLess(checks.index('busy-consumer-released'), checks.index('first-close-exit'))
            self.assertIn('native-inventory-restored', checks)
            if '/pefs/' in route['key']:
                recipe = catalog['recipes'][route['recipe_sha256']]
                self.assertEqual(recipe['parameters']['private_diagnostics'], {'busy': {'busy-close-refused': 'Device busy'}})
            if route['key'].startswith('freebsd/V06/cryptomator/'):
                recipe = catalog['recipes'][route['recipe_sha256']]
                self.assertEqual(recipe['parameters']['private_diagnostics']['busy']['busy-close-refused'],
                                 'Managed close was not confirmed')

    def test_round_contains_platform_and_regression_recipes_with_their_dependencies(self):
        catalog, rows = qualification_candidates("1" * 64, self.registered)
        self.assertEqual(catalog["kind"], "qualification")
        keys = [row["key"] for row in rows]
        self.assertEqual(keys, sorted(set(keys)))
        available = set(keys)
        self.assertEqual({row["host"] for row in rows}, set(HOST_IDS))
        counted = {(row["host"], row["id"]) for row in rows}
        for expected in (("dragonflybsd", "Y03"), ("macos", "M05"), ("archlinux", "L06"), ("gentoo", "D06"),
                         ("freebsd", "V03"), ("netbsd", "V09"), ("netbsd", "R01"), ("macos", "R01"), ("openbsd", "O05")):
            self.assertIn(expected, counted)
        self.assertIn("debian/V01/luks/ext4/inner/file/mixed/cli/passphrase/aes/default", available)
        self.assertIn("opensuse/V01/luks/xfs/inner/file/mixed/cli/passphrase/aes/default", available)
        for row in rows:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(hashlib.sha256(json_bytes(recipe)).hexdigest(), row["recipe_sha256"])
            self.assertEqual(recipe["requires"], row["requires"])
            self.assertTrue(set(row["requires"]) <= available)
            with self.subTest(key=row['key']):
                self.assertIsInstance(required_capabilities(recipe), set)
                self.assertIsInstance(required_tools(recipe), set)

    def test_mac_startup_can_run_alone_with_a_saved_package(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog

        _, rows = candidate_catalog(['macos'], '1' * 64, self.registered, suites=['macos-startup'], cases=['S05'], reboot_hosts=set())
        [row] = rows
        self.assertTrue(row['key'].endswith('/macos-accessible-window'))
        self.assertEqual(row['requires'], [])
        self.assertIn('focused-window-confirmed', row['assertions'])

    def test_uncovered_procedures_and_distinct_file_recipes_are_reported(self):
        catalog, rows = qualification_candidates("1" * 64, self.registered)
        keys = {row["key"] for row in rows}
        for host in HOST_IDS:
            expected_file = {key for key in required_fixed_keys(host) if key.split("/")[1].startswith("E")}
            self.assertEqual(len(expected_file), 16)
            self.assertTrue(expected_file <= keys)
        gaps = "; ".join(other_qualification_gaps(rows))
        self.assertNotIn('B01–B06, S01–S04, S08 or E01–E11 recipes', gaps)
        self.assertNotIn("full S05 procedures", gaps)
        [mac_window] = [row for row in rows if row['host'] == 'macos' and row['id'] == 'S05']
        self.assertTrue(mac_window['key'].endswith('/macos-accessible-window'))
        self.assertIn('focused-window-confirmed', mac_window['assertions'])
        missing_focus = mac_window | {"assertions": [item for item in mac_window['assertions']
                                                       if item != 'focused-window-confirmed']}
        self.assertIn('1 full S05 procedures, starting with macos/S05',
                      other_qualification_gaps([missing_focus if row == mac_window else row for row in rows]))
        for identifier, label in (('S06', 'S06–S07 procedures'), ('S07', 'S06–S07 procedures'),
                                  ('R06', 'R01–R08 procedures')):
            self.assertNotIn(label, gaps)
            [mac] = [row for row in rows if row['host'] == 'macos' and row['id'] == identifier]
            self.assertIn('1 ' + label + ', starting with macos/' + identifier,
                          other_qualification_gaps([row for row in rows if row != mac]))
        self.assertNotIn('BSD and macOS R03 worker-loss routes', gaps)
        self.assertTrue(set(bsd_macos_worker_loss_keys('openbsd')) <= keys)
        self.assertEqual({row['host'] for row in rows if row['id'] == 'R06'}, set(HOST_IDS))
        self.assertNotIn('L04', {row['id'] for row in rows})
        for host in LINUX:
            key = f'{host}/V01/luks/ntfs/inner/file/mixed/cli/passphrase/aes/default'
            [row] = [item for item in rows if item['key'] == key]
            self.assertIn('verify-ntfs-unrelated-access-denied', row['assertions'])
            for backend in ('gocryptfs', 'cryptomator'):
                key = f'{host}/V09/{backend}/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                [row] = [item for item in rows if item['key'] == key]
                self.assertIn('native-create-profile-match', row['assertions'])
                self.assertIn('created-vault-closed', row['assertions'])
            for backend in ('cryfs', 'gocryptfs', 'cryptomator'):
                key = f'{host}/V04/{backend}/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                [row] = [item for item in rows if item['key'] == key]
                checks = row['assertions']
                self.assertLess(checks.index('first-detached'), checks.index('wrong-exit'))
                self.assertLess(checks.index('wrong-native-resources-absent'), checks.index('second-preferences-match'))
                key = f'{host}/V05/{backend}/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                [row] = [item for item in rows if item['key'] == key]
                checks = row['assertions']
                self.assertLess(checks.index('first-preferences-match'), checks.index('same-source-exit'))
                self.assertLess(checks.index('same-source-payload-unchanged'), checks.index('alias-source-exit'))
                self.assertLess(checks.index('alias-source-payload-unchanged'), checks.index('first-close-exit'))
                key = f'{host}/V06/{backend}/btrfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                [row] = [item for item in rows if item['key'] == key]
                checks = row['assertions']
                self.assertLess(checks.index('busy-consumer-admitted'), checks.index('busy-exit'))
                self.assertLess(checks.index('busy-payload-unchanged'), checks.index('busy-consumer-released'))
                self.assertLess(checks.index('busy-consumer-released'), checks.index('first-close-exit'))
                for filesystem in ('btrfs', 'ext4', 'xfs', 'exfat', 'ntfs', 'ufs2'):
                    key = f'{host}/V02/{backend}/{filesystem}/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                    [row] = [item for item in rows if item['key'] == key]
                    self.assertIn('namespace-payload-move-file-between-parents', row['assertions'])
                    self.assertIn('directory-unrelated-access-denied', row['assertions'])
                    self.assertIn('verify-payload-verify-second-txt', row['assertions'])
                    recipe = catalog['recipes'][row['recipe_sha256']]
                    if filesystem == 'ntfs':
                        self.assertIn('native-ntfs-ready', row['assertions'])
                        self.assertEqual(required_capabilities(recipe), {'fuse.device-access'})
                    elif filesystem == 'ufs2':
                        self.assertIn('corrected-ufs2-driver-match', row['assertions'])
                        self.assertEqual(required_capabilities(recipe), {'fuse.device-access', 'host.linux-ufs2'})
                    else:
                        self.assertEqual(required_capabilities(recipe), {'fuse.device-access', f'kernel.module.{filesystem}'})
            for backend in ('luks', 'luks1'):
                for filesystem in ('ntfs', 'exfat'):
                    key = f'{host}/V01/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default'
                    [case] = [row for row in rows if row['key'] == key]
                    self.assertIn(f'{filesystem}-feature-observations-recorded', case['assertions'])
                    if filesystem == 'exfat':
                        recipe = catalog['recipes'][case['recipe_sha256']]
                        self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.exfat'})
        self.assertEqual({row['host'] for row in rows if row['id'] == 'L07'}, LINUX)
        self.assertNotIn("R02 default directory routes", gaps)
        default_hammer2 = "dragonflybsd/R02/cryfs/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default"
        wrong_hammer2 = [row | {"key": default_hammer2.replace("/hammer2/", "/ufs2/")} if row["key"] == default_hammer2 else row
                         for row in rows]
        self.assertIn("1 R02 default directory routes, starting with " + default_hammer2, other_qualification_gaps(wrong_hammer2))
        self.assertNotIn("R07 credential entry routes", gaps)
        mac_refusal_key = "macos/R07/cryfs/apfs/backing/file-backed-dir/login-user/cli/passphrase/none/credential-refusals"
        only_happy_mac = [row for row in rows if row["key"] != mac_refusal_key]
        self.assertIn("1 R07 credential entry routes, starting with " + mac_refusal_key, other_qualification_gaps(only_happy_mac))
        self.assertNotIn("R08 binary keyfile routes", gaps)
        missing_veracrypt = 'dragonflybsd/R08/veracrypt/hammer2/inner/file/mixed/cli/keyfile/aes/default'
        remaining = [row for row in rows if row['key'] != missing_veracrypt]
        self.assertIn('1 R08 binary keyfile routes, starting with ' + missing_veracrypt, other_qualification_gaps(remaining))
        self.assertNotIn("Linux R03 worker-loss routes", gaps)
        without_arch_cryfs = [row for row in rows if not row['key'].startswith('archlinux/R03/cryfs/')]
        self.assertIn("1 Linux R03 worker-loss routes, starting with archlinux/R03/cryfs/none/none/file-backed-dir/login-user/cli/passphrase/none/default",
                      other_qualification_gaps(without_arch_cryfs))
        without_arch_close = [row for row in rows if not row['key'].startswith('archlinux/R04/')]
        self.assertIn("1 R04 configured-close routes, starting with archlinux/R04/luks/btrfs/inner/file/mixed/cli/passphrase/aes/default",
                      other_qualification_gaps(without_arch_close))
        dragonfly_key = "dragonflybsd/R04/luks1/ufs1/container/file/mixed/cli/passphrase/aes/default"
        alternate = [row | {"key": dragonfly_key.replace("/ufs1/", "/hammer2/")} if row["key"] == dragonfly_key else row
                     for row in rows]
        self.assertIn(f"1 R04 configured-close routes, starting with {dragonfly_key}", other_qualification_gaps(alternate))
        self.assertNotIn("DragonFly Y06 helper and process-loss routes", gaps)
        self.assertNotIn("DragonFly Y02 HAMMER2 routes", gaps)
        self.assertNotIn('DragonFly Y01 file routes', gaps)
        self.assertNotIn('Linux L05 UFS2 routes', gaps)
        missing_ufs2_directory = 'archlinux/L05/cryfs/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
        without_ufs2_directory = [row for row in rows if row['key'] != missing_ufs2_directory]
        self.assertIn('1 Linux L05 UFS2 routes, starting with ' + missing_ufs2_directory,
                      other_qualification_gaps(without_ufs2_directory))

    def test_qualification_returns_the_frozen_catalog_when_all_declared_gates_are_met(self):
        lockfile = "1" * 64
        expected = qualification_candidates(lockfile, self.registered)
        _, rows = expected

        def keys_for(host, identifiers):
            return {row["key"] for row in rows if row["host"] == host and row["id"] in identifiers}

        with (patch.multiple("lurker_lab.suites.planning.qualification_scope",
                             storage_scope_keys=lambda host, **_: keys_for(host, {"V01", "V02", "V03"}),
                             refusal_scope_keys=lambda host: keys_for(host, {"V04", "V05", "V06", "V07", "V08"}),
                             metadata_scope_keys=lambda host: keys_for(host, {"V09"}),
                             reboot_scope_keys=lambda host: keys_for(host, {"V10"})),
              patch("lurker_lab.suites.planning.qualification_requirements.other_qualification_gaps", return_value=[]) as other):
            self.assertEqual(qualification_catalog(lockfile), expected)
            other.assert_called_once_with(rows)
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
        self.assertEqual({row["key"] for row in rows if row["id"] == "V10"},
                         {key for host in HOST_IDS for key in reboot_scope_keys(host)})

    def test_unassigned_hosts_freeze_v10_policy_and_assigned_guests_still_require_native_cases(self):
        from lurker_lab.suites.cases import CaseBlocked
        from lurker_lab.suites.freebsd.freebsd_directory_reboot import freebsd_directory_reboot_recipe
        from lurker_lab.suites.freebsd.freebsd_reboot_case import freebsd_reboot_recipe
        from lurker_lab.suites.operations import execute_case
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
        from lurker_lab.suites.planning.reboot_policy import apply_reboot_assignments

        original_catalog, original_rows = qualification_candidates('1' * 64, self.registered)
        catalog, rows = apply_reboot_assignments(original_catalog, original_rows, {'freebsd'})
        selected = {row['key']: row for row in rows if row['id'] == 'V10'}
        expected = {key for host in HOST_IDS if host != 'freebsd' for key in reboot_scope_keys(host)}
        native_directories = [freebsd_directory_reboot_recipe(backend) for backend in ('cryfs', 'cryptomator', 'gocryptfs', 'pefs')]
        native_recipes = [freebsd_reboot_recipe(), bsd_veracrypt_reboot_recipe('freebsd'), *native_directories]
        self.assertEqual(set(selected), expected | {recipe['key'] for recipe in native_recipes})
        for recipe in native_recipes:
            self.assertEqual(catalog['recipes'][selected[recipe['key']]['recipe_sha256']], recipe)
        key = reboot_scope_keys('debian')[0]
        row = selected[key]
        recipe = catalog['recipes'][row['recipe_sha256']]
        case = Mock(recipe=recipe, planned=row)
        case.block.side_effect = CaseBlocked('setup')
        context = {'inputs': None, 'identity': SimpleNamespace(host_id='debian'), 'state': {}, 'allow_reboot': False}
        with self.assertRaises(CaseBlocked):
            execute_case(case, context)
        case.block.assert_called_once_with('setup', {'capability': 'disposable-reboot-guest',
                                                    'policy': 'site-reboot-guest-unassigned'})
        with self.assertRaisesRegex(ValueError, 'without a reboot guest'):
            execute_case(case, context | {'allow_reboot': True})
        mirror = next(key for key in reboot_scope_keys('openbsd') if '/raid1c/' in key)
        incomplete = [row for row in original_rows if row['key'] != mirror]
        with patch('lurker_lab.suites.planning.qualification_candidates.qualification_candidates',
                   return_value=(original_catalog, incomplete)):
            with patch('lurker_lab.suites.planning.qualification_requirements.other_qualification_gaps', return_value=[]):
                _, unassigned = qualification_catalog('1' * 64, reboot_hosts=set())
                self.assertIn(mirror, {row['key'] for row in unassigned})
            with self.assertRaisesRegex(ValueError, '1 V10 recipes, starting with ' + mirror):
                qualification_catalog('1' * 64, reboot_hosts={'openbsd'})
        _, unassigned = qualification_catalog('1' * 64, reboot_hosts=set())
        self.assertEqual({row['key'] for row in unassigned if row['id'] == 'V10'},
                         {key for host in HOST_IDS for key in reboot_scope_keys(host)})
        _, assigned = qualification_catalog('1' * 64, reboot_hosts={'openbsd'})
        self.assertIn(mirror, {row['key'] for row in assigned})

    def test_platform_reboot_policy_applies_only_to_hosts_without_an_assignment(self):
        from lurker_lab.suites.freebsd.freebsd_reboot_case import freebsd_reboot_recipe
        from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS, apply_reboot_assignments

        candidates = qualification_candidates('1' * 64, self.registered)
        catalog, rows = apply_reboot_assignments(*candidates, {'dragonflybsd'})
        platform = {row['key']: row for row in rows if row['id'] in {'F06', 'N06', 'Y07'}}
        self.assertEqual(set(platform), set(PLATFORM_REBOOT_KEYS.values()))
        combined = platform.pop(PLATFORM_REBOOT_KEYS['dragonflybsd'])
        self.assertEqual(catalog['recipes'][combined['recipe_sha256']]['operation'], 'dragonfly-combined-reboot')
        self.assertEqual([dependency.split('/')[1] for dependency in combined['requires']], ['B05'])
        for row in platform.values():
            self.assertEqual(row['requires'], [])
            self.assertEqual(row['suite'], 'platform')
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertIs(recipe['parameters']['site_reboot_assignment'], False)
        catalog, rows = apply_reboot_assignments(*candidates, {'freebsd'})
        [blocked] = [row for row in rows if row['id'] == 'Y07']
        self.assertEqual(blocked['key'], combined['key'])
        self.assertEqual(blocked['requires'], [])
        self.assertEqual(catalog['recipes'][blocked['recipe_sha256']]['operation'], 'guest-reboot-policy')
        [row] = [row for row in rows if row['key'] == PLATFORM_REBOOT_KEYS['freebsd']]
        self.assertEqual(catalog['recipes'][row['recipe_sha256']], freebsd_reboot_recipe('F06'))
        self.assertEqual([dependency.split('/')[1] for dependency in row['requires']], ['B05'])

    def test_linux_reboot_selects_all_default_file_and_directory_backends(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.planning.execution_order import execution_order
        from lurker_lab.suites.linux.linux_directory_reboot import linux_directory_reboot_recipe
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys

        catalog, rows = candidate_catalog(
            ['debian'], '1' * 64, self.registered, suites=['linux-reboot'], cases=['V10'], reboot_hosts={'debian'})
        ordered = execution_order(rows, catalog['recipes'])
        self.assertEqual([row['key'] for row in ordered], sorted(reboot_scope_keys('debian')))
        for row in ordered:
            recipe = catalog['recipes'][row['recipe_sha256']]
            _, _, backend, _, fixture, *_ = row['key'].split('/')
            expected = (linux_directory_reboot_recipe('debian', backend) if fixture == 'backing'
                        else storage_case_recipe('debian', 'V10', backend=backend))
            self.assertEqual(recipe, expected)
            steps = row['assertions']
            self.assertLess(steps.index('open-fixture-ready-for-reboot'), steps.index('normal-reboot-confirmed'))
            verify = 'verify-exit' if fixture == 'backing' else 'open-verify-exit'
            self.assertLess(steps.index('original-reboot-resources-released'), steps.index(verify))

    def test_netbsd_candidate_reboot_selects_both_original_vaults_without_build_steps(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys

        catalog, rows = candidate_catalog(
            ['netbsd'], '1' * 64, self.registered, suites=['netbsd-reboot'], cases=['V10'], reboot_hosts={'netbsd'})
        self.assertEqual([row['key'] for row in rows], list(reboot_scope_keys('netbsd')))
        for row, operation, verify in zip(rows, ('netbsd-storage-reboot', 'netbsd-directory-reboot'),
                                          ('open-verify-exit', 'verify-exit'), strict=True):
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(row['requires'], [])
            self.assertEqual(recipe['operation'], operation)
            steps = row['assertions']
            self.assertLess(steps.index('open-fixture-ready-for-reboot'), steps.index('normal-reboot-confirmed'))
            self.assertLess(steps.index('reboot-installed-artifact-match'), steps.index(verify))

    def test_openbsd_candidate_reboot_selects_all_four_vaults_without_build_steps(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.openbsd.openbsd_directory_reboot import openbsd_directory_reboot_recipe
        from lurker_lab.suites.planning.execution_order import REBOOT_OPERATIONS
        from lurker_lab.suites.openbsd.openbsd_raid1c_recipe import openbsd_raid1c_reboot_recipe
        from lurker_lab.suites.openbsd.openbsd_reboot_recipe import openbsd_reboot_recipe
        from lurker_lab.suites.worker import required_capabilities, required_tools

        catalog, rows = candidate_catalog(
            ['openbsd'], '1' * 64, self.registered, suites=['openbsd-reboot'], cases=['V10'], reboot_hosts={'openbsd'})
        selected = {row['key']: row for row in rows}
        crypto, cryfs = openbsd_reboot_recipe(), openbsd_directory_reboot_recipe()
        veracrypt = bsd_veracrypt_reboot_recipe('openbsd')
        mirror = openbsd_raid1c_reboot_recipe()
        self.assertEqual(required_tools(mirror), {'cc', 'python'})
        self.assertEqual(required_capabilities(mirror), {'setting.openbsd.memory-maps'})
        self.assertEqual(set(selected), {crypto['key'], cryfs['key'], veracrypt['key'], mirror['key']})
        for recipe in (crypto, cryfs, veracrypt, mirror):
            self.assertIn(recipe['operation'], REBOOT_OPERATIONS)
            row = selected[recipe['key']]
            self.assertEqual(row['requires'], [])
            self.assertEqual(catalog['recipes'][row['recipe_sha256']], recipe)
        steps = selected[crypto['key']]['assertions']
        self.assertLess(steps.index('reboot-installed-artifact-match'), steps.index('open-verify-exit'))
        self.assertLess(steps.index('open-verify-source-chain-match'), steps.index('payload-verify-verify-second-txt'))
        steps = selected[cryfs['key']]['assertions']
        self.assertLess(steps.index('original-ciphertext-directory'), steps.index('verify-payload-verify-second-txt'))
        self.assertEqual(required_tools(cryfs), {'cc', 'python'})
        self.assertEqual(required_capabilities(cryfs), {'setting.openbsd.memory-maps'})

    def test_dragonfly_y07_selects_all_three_engines_under_one_reboot(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.planning.execution_order import REBOOT_OPERATIONS
        from lurker_lab.suites.planning.reboot_policy import PLATFORM_REBOOT_KEYS

        catalog, [row] = candidate_catalog(
            ['dragonflybsd'], '1' * 64, self.registered, suites=['dragonfly-reboot'], cases=['Y07'],
            reboot_hosts={'dragonflybsd'})
        recipe = catalog['recipes'][row['recipe_sha256']]
        self.assertEqual(row['key'], PLATFORM_REBOOT_KEYS['dragonflybsd'])
        self.assertEqual(row['requires'], [])
        self.assertEqual(recipe['fixture'], 'assigned-gpt-partition')
        self.assertIn(recipe['operation'], REBOOT_OPERATIONS)
        self.assertEqual(required_tools(recipe), {'python', 'cc'})
        self.assertEqual(required_capabilities(recipe),
                         {'fuse.device-access', 'setting.dragonfly.stock-fuse', 'setting.dragonfly.device-mapper'})
        checks = row['assertions']
        self.assertEqual(checks.count('normal-reboot-confirmed'), 1)
        for engine in ('cryfs', 'cryptomator', 'gocryptfs'):
            self.assertLess(checks.index(engine + '-append-volume-before-reboot'), checks.index('open-fixture-ready-for-reboot'))
            self.assertLess(checks.index('reboot-installed-artifact-match'), checks.index(engine + '-original-ciphertext-directory'))
            for name in ('bitcoin-pdf', 'ethereum-pdf', 'transformer-pdf', 'page-txt', 'second-txt'):
                self.assertIn(engine + '-verify-payload-verify-' + name, checks)

    def test_dragonfly_candidate_reboot_selects_file_and_directory_engines_without_build_steps(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog

        catalog, rows = candidate_catalog(
            ['dragonflybsd'], '1' * 64, self.registered, suites=['dragonfly-reboot'], cases=['V10'],
            reboot_hosts={'dragonflybsd'})
        luks1 = 'dragonflybsd/V10/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default'
        veracrypt = 'dragonflybsd/V10/veracrypt/hammer2/inner/file/mixed/cli/passphrase/aes/default'
        directories = {f'dragonflybsd/V10/{engine}/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                       for engine in ('cryfs', 'cryptomator', 'gocryptfs')}
        self.assertEqual({row['key'] for row in rows}, directories | {luks1, veracrypt})
        for row in rows:
            self.assertEqual(row['requires'], [])
            key = row['key']
            operation = {luks1: 'dragonfly-storage-reboot', veracrypt: 'bsd-veracrypt-reboot'}.get(key, 'dragonfly-directory-reboot')
            self.assertEqual(catalog['recipes'][row['recipe_sha256']]['operation'], operation)
            readback = 'verify-payload-verify-second-txt' if key in directories else 'payload-verify-verify-second-txt'
            self.assertIn(readback, row['assertions'])

    def test_freebsd_candidate_reboot_selects_geli_veracrypt_and_all_four_directory_engines(self):
        from lurker_lab.suites.planning.candidate_catalog import candidate_catalog
        from lurker_lab.suites.freebsd.freebsd_reboot_case import REBOOT_KEYS

        catalog, rows = candidate_catalog(
            ['freebsd'], '1' * 64, self.registered, suites=['freebsd-reboot'], cases=['V10'], reboot_hosts={'freebsd'})
        directories = {f'freebsd/V10/{engine}/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default'
                       for engine in ('cryfs', 'cryptomator', 'gocryptfs', 'pefs')}
        veracrypt = 'freebsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default'
        self.assertEqual({row['key'] for row in rows}, directories | {REBOOT_KEYS['V10'], veracrypt})
        for row in rows:
            self.assertEqual(row['requires'], [])
            if row['key'] in directories:
                self.assertEqual(catalog['recipes'][row['recipe_sha256']]['operation'], 'freebsd-directory-reboot')
                self.assertIn('verify-payload-verify-second-txt', row['assertions'])

    def test_luks1_development_selection_contains_distinct_lifecycle_and_refusal_cases(self):
        catalog, rows = development_catalog(sorted(LINUX), '1' * 64, self.registered, suite='linux-luks1')
        selected = {row['key']: row for row in rows if row['id'].startswith('V')}
        expected = {f'{host}/{identifier}/luks1/btrfs/inner/file/mixed/cli/passphrase/aes/default'
                    for host in LINUX for identifier in ('V01', 'V04', 'V05', 'V06')}
        expected.update(f'{host}/V01/luks1/{filesystem}/inner/file/mixed/cli/passphrase/aes/default'
                        for host in LINUX for filesystem in ('ext4', 'xfs'))
        expected.update(f'{host}/V01/luks1/{filesystem}/inner/device/mixed/cli/passphrase/aes/default'
                        for host in LINUX for filesystem in ('btrfs', 'ext4', 'xfs'))
        self.assertEqual(set(selected), expected)
        for row in selected.values():
            recipe = catalog['recipes'][row['recipe_sha256']]
            if '/device/' in row['key']:
                self.assertEqual(recipe['parameters']['profile']['backend'], 'luks1')
                self.assertIn('device-luks1-profile-match', row['assertions'])
            else:
                self.assertEqual(recipe['parameters']['create_profile'], {'backend': 'luks1', 'cipher': 'aes'})
            filesystem = recipe['parameters']['profile']['filesystem']
            self.assertEqual(required_capabilities(recipe), {'kernel.module.dm_crypt', 'kernel.module.' + filesystem})
        _, qualification = qualification_candidates('1' * 64, self.registered)
        self.assertTrue(expected <= {row['key'] for row in qualification})

    def test_a_changed_recipe_for_the_same_key_refuses_the_round(self):
        def conflicting_selection(hosts, lockfile, registered, *, suite):
            catalog, rows = development_catalog(hosts, lockfile, registered, suite=suite)
            if suite == "file":
                row = rows[0]
                recipe = catalog["recipes"][row["recipe_sha256"]] | {"timeout_seconds": 12345}
                stamp = hashlib.sha256(json_bytes(recipe)).hexdigest()
                catalog["recipes"][stamp] = recipe
                row["recipe_sha256"] = stamp
            return catalog, rows

        with patch("lurker_lab.suites.planning.qualification_candidates.development_catalog", side_effect=conflicting_selection):
            with self.assertRaisesRegex(ValueError, "selections disagree on the recipe for"):
                qualification_candidates("1" * 64, self.registered)
