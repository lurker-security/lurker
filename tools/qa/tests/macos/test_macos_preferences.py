import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.macos.macos_directory_storage import MacDirectoryStorage
from lurker_lab.suites.macos.macos_preferences import (OPERATION, PHASES, MacPreferencesLifecycle,
                                                containing_mount, preferences_expected, run_phase)
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.worker import required_capabilities, required_tools


class MacPreferencesTests(unittest.TestCase):
    def retained_fence(self, lifecycle_type=MacPreferencesLifecycle):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        vault, point = work / 'vault', work / 'mount'
        vault.mkdir(mode=0o700)
        point.mkdir(mode=0o700)
        point.chmod(0)
        self.addCleanup(point.chmod, 0o700)
        source, target = vault.stat(), point.stat()
        lifecycle = object.__new__(lifecycle_type)
        lifecycle.case = Mock(status='FAIL', retained=[], work=work)
        lifecycle.source, lifecycle.mountpoint = vault, str(point)
        lifecycle.source_identity = (source.st_dev, source.st_ino)
        lifecycle.backend, lifecycle.binary = 'cryptomator', '/installed/lurker'
        lifecycle.initial_mounts, lifecycle.environment = [], {}
        lifecycle.closed = Mock(return_value=True)
        record = {'backend': 'cryptomator', 'source': str(vault), 'mountpoint': str(point), 'mount_identity': None,
                  'source_identity': {'device': source.st_dev, 'inode': source.st_ino},
                  'fence': {'armed': True, 'identity': {'device': target.st_dev, 'inode': target.st_ino},
                            'original_mode': 0o700, 'owner': os.getuid()}}
        return lifecycle, point, record

    def test_failed_detached_cryptomator_mount_restores_the_owned_fence_without_changing_status(self):
        lifecycle, point, record = self.retained_fence()

        def unmount(*args, **kwargs):
            point.chmod(0o700)
            return {'status': 'completed', 'exit': 1}

        lifecycle.case.cleanup_operation.side_effect = unmount
        with (patch('lurker_lab.suites.directories.directory_preferences.case_sessions', side_effect=[[record], []]),
              patch('lurker_lab.suites.macos.macos_preferences.cleanup_private_trees', return_value={'clean': True}) as cleanup):
            self.assertEqual(lifecycle.cleanup(), {'clean': True})
        lifecycle.case.cleanup_operation.assert_called_once_with(
            'preferences-restore-detached-fence',
            ['/installed/lurker', 'unmount', '--method', 'cryptomator', str(lifecycle.source)],
            lifecycle.case.work, lifecycle.environment, timeout_seconds=30)
        cleanup.assert_called_once_with(lifecycle.case)
        self.assertEqual(lifecycle.case.status, 'FAIL')

    def test_detached_fence_with_a_changed_source_stays_retained(self):
        lifecycle, _, record = self.retained_fence()
        record['source_identity']['inode'] = 0
        with (patch('lurker_lab.suites.directories.directory_preferences.case_sessions', return_value=[record]),
              patch('lurker_lab.suites.macos.macos_preferences.cleanup_private_trees', return_value={'clean': True}) as cleanup):
            self.assertFalse(lifecycle.cleanup()['clean'])
        lifecycle.case.cleanup_operation.assert_not_called()
        cleanup.assert_not_called()

    def test_a_detached_mount_with_a_live_session_keeps_the_payload_and_backing(self):
        for kind in ("cryfs", "gocryptfs"):
            lifecycle, point, record = self.retained_fence()
            lifecycle.backend = kind
            with (patch('lurker_lab.suites.directories.directory_preferences.case_sessions', return_value=[record]),
                  patch('lurker_lab.suites.macos.macos_preferences.cleanup_private_trees') as cleanup):
                self.assertFalse(lifecycle.cleanup()['clean'])
                cleanup.assert_not_called()
                storage, _, _ = self.retained_fence(MacDirectoryStorage)
                storage.mounts = Mock(return_value="")
                storage.image = Mock()
                self.assertFalse(storage.retire('retire', cleanup=True))
                storage.image.retire.assert_not_called()

    def test_directory_storage_restores_the_failed_fence_before_retiring_its_backing(self):
        lifecycle, point, record = self.retained_fence(MacDirectoryStorage)
        del lifecycle.closed
        lifecycle.filesystem = 'apfs'
        lifecycle.backing_mounts = ['/dev/disk5s1 on /private/backing (apfs, local)']
        lifecycle.mounts = Mock(return_value='\n'.join(lifecycle.backing_mounts))
        lifecycle.image = Mock(original={'mounted': True})
        lifecycle.image.observe.return_value = lifecycle.image.original
        actions = []

        def unmount(*args, **kwargs):
            actions.append('restore-fence')
            point.chmod(0o700)
            return {'status': 'completed', 'exit': 1}

        def retire(*args, **kwargs):
            actions.append('retire-backing')
            return True

        lifecycle.case.cleanup_operation.side_effect = unmount
        lifecycle.retire = Mock(side_effect=retire)
        with (patch('lurker_lab.suites.directories.directory_preferences.case_sessions', side_effect=[[record], []]),
              patch('lurker_lab.suites.macos.macos_directory_storage.cleanup_private_trees',
                    side_effect=lambda _: {'clean': point.stat().st_mode & 0o777 == 0o700})):
            self.assertEqual(lifecycle.cleanup(), {'clean': True})
        self.assertEqual(actions, ['restore-fence', 'retire-backing'])
        lifecycle.image.observe.assert_called_once_with('preferences-fence-released-backing', cleanup=True)
        self.assertEqual(lifecycle.case.status, 'FAIL')

    def test_profile_cases_require_fs_kit_for_cryfs_authentication(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='directory-metadata')
        cases = [row for row in rows if row['id'] == 'V09']
        self.assertEqual({row['key'].split('/')[2] for row in cases}, {'gocryptfs', 'cryfs', 'cryptomator'})
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], OPERATION)
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            cryfs = recipe['parameters']['backend'] == 'cryfs'
            self.assertEqual(required_capabilities(recipe), {'macos.fuse-t-installation'} if cryfs else set())
            self.assertEqual('cryfs-profile-terminal-protocol' in row['assertions'], cryfs)
            self.assertEqual(row['assertions'][-3:], ['native-create-profile-match', 'created-vault-closed', 'cleanup-complete'])

    def test_mac_pilot_selects_every_directory_engine_on_default_apfs_backing(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='macos-preferences')
        cases = [row for row in rows if row['id'] == 'R02']
        self.assertEqual(len(cases), 3)
        self.assertEqual({row['key'].split('/')[2] for row in cases}, {'gocryptfs', 'cryfs', 'cryptomator'})
        for row in cases:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], OPERATION)
            self.assertEqual(recipe['parameters']['filesystem'], 'apfs')
            self.assertEqual(required_tools(recipe), {'python', 'cc'})
            self.assertEqual(required_capabilities(recipe), {'macos.fuse-t-installation'})
            self.assertTrue(all(phase + '-preferences-match' in row['assertions'] for phase in PHASES))

    def test_mac_credentials_use_a_fresh_installed_cryfs_vault_for_refusals(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='macos-preferences')
        selected = {row['key'].split('/')[-1]: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'R07'}
        self.assertEqual(set(selected), {'happy-only', 'credential-refusals'})
        happy, refusal = selected['happy-only'], selected['credential-refusals']
        self.assertEqual(refusal['requires'], happy['requires'])
        self.assertEqual(required_tools(refusal), {'python', 'cc'})
        self.assertEqual(required_capabilities(refusal), {'macos.fuse-t-installation'})
        checks = [item['id'] for item in refusal['assertions']]
        self.assertLess(checks.index('credential-open-detached'), checks.index('trimmed-password-exit'))
        self.assertEqual(checks[-2:], ['cancelled-create-publication-absent', 'cleanup-complete'])

    def test_cryfs_refusals_use_private_input_and_detect_publication_or_changed_identity(self):
        for damage in ('none', 'cancelled', 'replaced', 'session'):
            with self.subTest(damage=damage):
                lifecycle, point, _ = self.retained_fence()
                point.chmod(0o700)
                lifecycle.backend, lifecycle.inputs = 'cryfs', Mock()
                lifecycle.backing = lifecycle.backing_identity()
                case = lifecycle.case
                case.recipe = {'id': 'R07', 'parameters': {'terminal_input': 'passphrase-entry'}}
                values = []

                def terminal(label, argv, cwd, env, inputs, prompts, credentials, **options):
                    self.assertEqual(argv[1:4], ['create' if label == 'cancelled-create' else 'mount', '--method', 'cryfs'])
                    self.assertEqual((prompts, options['credential_mode']), (['Passphrase: '], 'passphrase-entry'))
                    values.extend(credentials)
                    if label == 'cancelled-create':
                        if damage == 'cancelled':
                            Path(argv[-1]).mkdir()
                        elif damage == 'replaced':
                            lifecycle.source.rename(case.work / 'saved')
                            lifecycle.source.mkdir()
                        elif damage == 'session':
                            sessions.return_value = [{'source': str(lifecycle.source)}]
                    return dict(protocol_valid=True, status='completed', exit=1, argv=argv, duration_ms=0, published_log=None)

                secret = '  Credential 密碼  '.encode()
                case.private_terminal_operation.side_effect = terminal
                with patch('lurker_lab.suites.directories.directory_preferences.case_sessions', return_value=[]) as sessions:
                    lifecycle.refuse_credentials(secret, mount_root_metadata(lifecycle.source.stat()), mount_root_metadata(point.stat()))
                self.assertEqual(values, [secret.strip(), b'', None])
                case.check.assert_called_with('cancelled-create-publication-absent', damage == 'none')

    def test_mac_keyfile_refusal_needs_the_installed_cli_and_macfuse(self):
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='macos-preferences')
        cases = {row['key'].split('/')[-1]: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'] == 'R08'}
        self.assertEqual(set(cases), {'happy-only', 'changed-keyfile'})
        for recipe in cases.values():
            self.assertEqual(recipe['requires'][0].split('/')[1], 'B05')
            self.assertEqual(required_tools(recipe), {'python'})
            self.assertEqual(required_capabilities(recipe), {'macos.macfuse-installation'})
        checks = [step['id'] for step in cases['changed-keyfile']['assertions']]
        self.assertLess(checks.index('open-detached'), checks.index('changed-keyfile-refused'))
        self.assertLess(checks.index('changed-keyfile-ciphertext-stable'), checks.index('reopen-payload-match'))

    def test_df_selects_one_native_mount_and_preserves_spaces(self):
        header = 'Filesystem 512-blocks Used Available Capacity Mounted on\n'
        native = '/dev/disk1s1 10000 100 9900 1% /Volumes/Fast Data\n'
        self.assertEqual(containing_mount(header + native), '/Volumes/Fast Data')
        for malformed in (header, header + native + native, header + 'disk 4 2 2 50% relative\n'):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                containing_mount(malformed)

    def test_worker_requires_the_exact_owned_local_mount_and_reuses_fixed_workload(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        mount = {'mountpoint': str(work / 'payload/mount'), 'system': 'Darwin', 'filesystem': 'fuse-t', 'readonly': False}
        request = {'schema': 1, 'phase': 'verify', 'mount': mount, 'work': str(work), 'compiled': {'system': 'Darwin'}}
        before = preferences_expected('first')
        after = preferences_expected('second')
        verified = preferences_expected('verify')
        self.assertNotEqual(before['preferences_sha256'], after['preferences_sha256'])
        self.assertEqual(after['preferences_sha256'], verified['preferences_sha256'])
        self.assertEqual(before['sentinel_sha256'], verified['sentinel_sha256'])
        with (patch('platform.system', return_value='Darwin'), patch('os.getuid', return_value=501),
              patch('os.geteuid', return_value=501), patch('lurker_lab.suites.macos.macos_preferences.NativeMountProbe') as probe,
              patch('lurker_lab.suites.macos.macos_preferences.MountGuard') as guard,
              patch('lurker_lab.suites.macos.macos_preferences.run_preferences_phase', return_value=verified) as workload):
            for modified in ({'readonly': True}, {'mountpoint': '/elsewhere/mount'}, {'filesystem': 'apfs'}):
                with self.assertRaisesRegex(ValueError, 'exact writable FSKit mount'):
                    run_phase(request | {'mount': mount | modified})
            workload.assert_not_called()
            probe.return_value = Mock()
            self.assertEqual(run_phase(request)['records'], verified)
            guard.assert_called_once_with(mount['mountpoint'], mount, 501, probe=probe.return_value)
            workload.assert_called_once_with(guard.return_value.__enter__.return_value, 'verify')
