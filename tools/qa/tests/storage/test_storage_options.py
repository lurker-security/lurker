import os
import plistlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.macos.macos_option_fixture import MacOptionFixture
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import refusal_scope_keys
from lurker_lab.suites.storage.storage_options import exercise_options, new_option_directory, storage_option_refusal
from lurker_lab.suites.storage.storage_options_recipe import HOSTS, macos_storage_refusal_recipe, storage_options_recipe
from lurker_lab.suites.storage.storage_source_digest import storage_fixture_image_hash


class StorageOptionControls(unittest.TestCase):
    def test_directory_refusal_only_runs_for_a_supported_method(self):
        for host in HOSTS:
            recipe = storage_options_recipe(host)
            parameters = recipe['parameters']
            with self.subTest(host=host):
                self.assertEqual(bool(parameters['directory_backend']), host != 'dragonflybsd')
                self.assertEqual('directory-filesystem' in parameters['private_diagnostics'], host != 'dragonflybsd')
                self.assertIn('readonly', parameters['private_diagnostics'])
                self.assertEqual(any('directory' in step['id'] for step in recipe['assertions']), host != 'dragonflybsd')

    def test_selection_admits_one_exact_v08_key_per_supported_host(self):
        registry = {host: supported_operations(host) for host in HOSTS}
        catalog, rows = development_catalog(sorted(HOSTS), '1' * 64, registry, suite='storage-options')
        self.assertEqual(catalog['kind'], 'storage-options-pilot')
        options = [row for row in rows if row['id'] == 'V08']
        self.assertEqual(len(options), len(HOSTS))
        for row in options:
            self.assertIn(row['key'], refusal_scope_keys(row['host']))
            self.assertEqual(row['requires'], [
                next(build['key'] for build in rows if build['host'] == row['host'] and build['id'] == 'B05')])

    def test_combined_linux_pilot_reuses_the_same_v08_recipe(self):
        registry = supported_operations('archlinux')
        _, combined = development_catalog(['archlinux'], '1' * 64, registry, suite='linux-btrfs')
        _, separate = development_catalog(['archlinux'], '1' * 64, registry, suite='storage-options')
        self.assertEqual([row for row in combined if row['id'] == 'V08'],
                         [row for row in separate if row['id'] == 'V08'])
        self.assertEqual({row['id'] for row in combined if row['id'].startswith('V')}, {'V01', 'V04', 'V05', 'V06', 'V08'})

    def test_bsd_selection_covers_each_required_directory_destination(self):
        hosts = ('dragonflybsd', 'freebsd', 'netbsd', 'openbsd')
        registry = {host: supported_operations(host) for host in hosts}
        catalog, rows = development_catalog(hosts, '1' * 64, registry, suite='storage-options')
        refusals = [row for row in rows if row['id'] == 'V07' and '/backing/' in row['key']]
        expected = {key for host in hosts for key in refusal_scope_keys(host)
                    if '/V07/' in key and '/backing/' in key}
        methods = {"freebsd": {"cryfs", "cryptomator", "gocryptfs", "pefs"},
                   "netbsd": {"cryfs"}, "openbsd": {"cryfs"}}
        self.assertCountEqual(((row['host'], row['key'].split('/')[2]) for row in refusals),
                              ((host, method) for host, values in methods.items() for method in values))
        self.assertEqual({row['key'] for row in refusals}, expected)
        for row in refusals:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertFalse(recipe['parameters']['force'])
            self.assertIn('destination-unchanged', row['assertions'])
            self.assertIn('no-active-create-session', row['assertions'])
            if '/pefs/' in row['key']:
                self.assertEqual(recipe['parameters']['refusal_prompts'], ['Passphrase: ', 'Confirm passphrase: '])
                self.assertEqual(recipe['parameters']['private_diagnostics']['refuse']['existing-destination'],
                                 'Reserve new private PEFS directory: File exists')
            else:
                self.assertNotIn('refusal_prompts', recipe['parameters'])

    def test_bsd_file_refusals_cover_the_native_file_routes(self):
        hosts = ('dragonflybsd', 'freebsd', 'netbsd', 'openbsd')
        registry = {host: supported_operations(host) for host in hosts}
        catalog, rows = development_catalog(hosts, '1' * 64, registry, suite='storage-options')
        refusals = [row for row in rows if row['id'] == 'V07' and '/inner/' in row['key']]
        expected = {key for host in hosts for key in refusal_scope_keys(host)
                    if '/V07/' in key and '/inner/' in key}
        self.assertEqual(len(refusals), 7)
        self.assertEqual({row['key'] for row in refusals}, expected)
        for row in refusals:
            recipe = catalog['recipes'][row['recipe_sha256']]
            self.assertEqual(recipe['operation'], 'bsd-file-destination-refusal')
            self.assertFalse(recipe['parameters']['force'])
            self.assertIn('no-active-create-lease', row['assertions'])

    @unittest.skipIf(os.getuid() == 0, 'native case requires a login user')
    def test_mac_drivers_and_tools_follow_the_fixture(self):
        from lurker_lab.suites.worker import required_capabilities, required_tools
        for suite in ('storage-options', 'macos-platform'):
            catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite=suite)
            for row in rows:
                if row['id'] not in {'V04', 'V05', 'V06', 'V07', 'V08', 'M02', 'M04'}:
                    continue
                recipe = catalog['recipes'][row['recipe_sha256']]
                backend = row['key'].split('/')[2]
                directory = backend in {'gocryptfs', 'cryfs', 'cryptomator'}
                capabilities = set()
                if row['id'] not in {'V07', 'V08'}:
                    if directory:
                        capabilities = {'macos.fuse-t-installation'}
                    elif backend == 'veracrypt':
                        capabilities = {'macos.macfuse-installation'}
                if row['id'] == 'M02':
                    capabilities.add('macos.macfuse3-runtime')
                with self.subTest(key=row['key']):
                    self.assertEqual(required_capabilities(recipe), capabilities)
                    self.assertEqual(required_tools(recipe), {'python', 'cc'} if directory else {'python'})

    def test_mac_uses_the_installed_cli_on_all_private_refusal_fixtures(self):
        identity = SimpleNamespace(host_id='macos', system='Darwin', uid=os.getuid())
        expected = set(refusal_scope_keys('macos'))
        catalog, rows = development_catalog(['macos'], '1' * 64, supported_operations('macos'), suite='storage-options')
        selected = {row['key']: catalog['recipes'][row['recipe_sha256']] for row in rows if row['id'].startswith('V')}
        self.assertEqual(len(expected), 21)
        self.assertEqual(set(selected), expected)
        for key, recipe in selected.items():
            self.assertEqual(recipe, storage_options_recipe('macos') if '/V08/' in key else macos_storage_refusal_recipe(key))
            self.assertTrue(recipe['parameters']['negative_tests_permitted'])
            self.assertEqual(recipe['requires'], [next(row['key'] for row in rows if row['id'] == 'B05')])
            self.assertEqual(recipe['artifact_kind'], 'installed')
            self.assertEqual(recipe['cleanup'], 'release-owned-storage')
            self.assertEqual(recipe['privilege'], key.split('/')[6])
            if recipe['id'] == 'V08':
                continue
            self.assertFalse(recipe['parameters']['force'])
            case = Mock(recipe=recipe, planned={'key': key}, status='PASS', retained=[])
            inputs = object()
            with (patch('platform.system', return_value='Darwin'),
                  patch('lurker_lab.suites.storage.storage_options.macos_storage_refusal') as run):
                storage_option_refusal(case, inputs, identity, {}, {})
            run.assert_called_once_with(case, inputs, identity, {}, {})
            case.block.assert_not_called()

    def fixture(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source, mount = root / 'source', root / 'mount'
        source.mkdir(mode=0o700)
        mount.mkdir(mode=0o700)
        home, tmp = root / 'home', root / 'tmp'
        home.mkdir(mode=0o700)
        tmp.mkdir(mode=0o700)
        image = source / 'image'
        recipe = storage_options_recipe('debian')
        case = Mock(recipe=recipe, work=root, retained=[])

        def check(name, value, **_details):
            expected = next(item['expected'] for item in recipe['assertions'] if item['id'] == name)
            if value != expected:
                raise CaseFailed(name)

        case.check.side_effect = check
        claim = {'image': str(image), 'source': None, 'mountpoint': str(mount), 'source_parent': str(source),
                 'source_parent_identity': mount_root_metadata(source.stat()),
                 'mountpoint_identity': mount_root_metadata(mount.stat())}

        def observe(action):
            if action == 'prepare':
                return {'claim': claim}
            return {'claim': claim | {'source': storage_source_record(image.stat())},
                    'state': {'status': 'closed', 'next_phase': 0}}

        fixture = SimpleNamespace(call=Mock(side_effect=observe), inputs=object(), identity=object(), uncertain=False,
                                  environment={'HOME': str(home), 'TMPDIR': str(tmp)})

        def create(action, image_arg, mount_arg, credential):
            self.assertEqual((action, image_arg, mount_arg), ('create', str(image), str(mount)))
            self.assertGreaterEqual(len(credential), 16)
            image.write_bytes(b'test image bytes')
            image.chmod(0o600)

        frontend = SimpleNamespace(binary='/usr/lib/lurker/bin/lurker', command=Mock(side_effect=create))
        inventory = {'valid': True, 'mounts': [], 'devices': []}
        capture = self.enterContext(patch('lurker_lab.suites.storage.storage_options.capture_storage', return_value=(None, inventory)))
        terminal = {'status': 'completed', 'exit': 1, 'protocol_valid': True, 'argv': [], 'duration_ms': 1,
                    'published_log': 'logs/refusal.log', 'diagnostics': {'removed-option': True, 'invalid-selection': True}}
        case.private_operation.return_value = terminal
        return case, frontend, fixture, image, capture, inventory, terminal

    def test_private_option_directory_corrects_only_the_inherited_group(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "private"
        group = directory.parent.stat().st_gid + 1
        original = os.fstat

        def inherit(descriptor, uid, gid):
            self.assertEqual(original(descriptor).st_ino, directory.lstat().st_ino)
            self.assertEqual((uid, gid), (-1, group))

        with patch('os.getgid', return_value=group), patch('os.fchown', side_effect=inherit) as change:
            new_option_directory(directory)
            change.assert_called_once()
            with self.assertRaises(FileExistsError):
                new_option_directory(directory)
            change.assert_called_once()

    def test_private_option_directory_rejects_a_replaced_descriptor(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "private"
        descriptor = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY)
        with (patch('os.getgid', return_value=directory.parent.stat().st_gid + 1),
              patch('lurker_lab.suites.storage.storage_options.open_mount_directory', return_value=descriptor),
              patch('os.fchown') as change):
            new_option_directory(directory)
            change.assert_not_called()
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_native_requests_use_independent_owned_inputs_and_send_no_credentials(self):
        case, frontend, fixture, image, capture, _, _ = self.fixture()
        readers = []
        original_observe = fixture.call.side_effect

        def digest(descriptor, expected):
            readers.append(descriptor)
            return storage_fixture_image_hash(descriptor, expected)

        def observe(action):
            if action == 'verify-closed':
                with self.assertRaises(OSError):
                    os.fstat(readers[-1])
            return original_observe(action)

        fixture.call.side_effect = observe
        with patch('lurker_lab.suites.storage.storage_options.storage_fixture_image_hash', side_effect=digest):
            exercise_options(case, frontend, fixture)
        readonly, filesystem = case.private_operation.call_args_list
        self.assertEqual(readonly.args[:2], ('readonly', [frontend.binary, 'mount', '--method', 'luks2', '--readonly',
                                                        str(image), str(case.work / 'mount')]))
        self.assertEqual(filesystem.args[:2], ('directory-filesystem', [frontend.binary, 'create', '--method', 'gocryptfs',
            '--filesystem', 'btrfs', str(case.work / 'payload' / 'invalid-directory')]))
        case.private_terminal_operation.assert_not_called()
        self.assertEqual([call.args[0] for call in fixture.call.call_args_list],
                         ['prepare', 'bind-source', 'verify-closed', 'verify-closed'])
        self.assertEqual(capture.call_count, 4)
        self.assertFalse(fixture.uncertain)

    def test_mac_v08_uses_the_real_shared_requests_and_fences_any_extra_mount(self):
        case, frontend, original, _, _, inventory, _ = self.fixture()
        case.recipe = storage_options_recipe('macos')
        case.add_evidence = Mock()
        mount_log = case.work / 'mount.log'
        mount_log.write_text('/dev/disk0 on / (apfs)\n')
        encryption = case.work / 'image.plist'
        encryption.write_bytes(plistlib.dumps({'encrypted': True}))

        def operation(label, *_args, **_kwargs):
            path = encryption if label == 'options-image-encryption' else mount_log
            return {'status': 'completed', 'exit': 0, 'log': path}

        case.operation.side_effect = case.cleanup_operation.side_effect = operation
        fixture = MacOptionFixture(case, object(), SimpleNamespace(uid=os.getuid()), original.environment, {})
        with patch('lurker_lab.suites.macos.macos_option_fixture.capture_storage', return_value=(None, inventory)), \
             patch('lurker_lab.suites.macos.macos_option_fixture.case_sessions', return_value=[]), \
             patch('lurker_lab.suites.macos.macos_option_fixture.registry_sessions', return_value=[]):
            def create(_action, image, *_args):
                Path(image).write_bytes(b'private image')
                Path(image).chmod(0o600)
            frontend.command.side_effect = create
            exercise_options(case, frontend, fixture)
            self.assertEqual(case.private_operation.call_args_list[0].args[1][3:5], ['apple', '--readonly'])
            self.assertEqual(case.private_operation.call_count, 2)
            self.assertFalse(fixture.uncertain)
            mount_log.write_text('/dev/disk77 on /unexpected (apfs)\n')
            self.assertFalse(fixture.cleanup(inventory)['clean'])
            self.assertTrue(fixture.source.exists())

    def test_mac_v08_failed_create_releases_only_the_original_empty_grant(self):
        for extra in (None, "image", "partial"):
            with self.subTest(extra=extra):
                case, _, original, _, _, inventory, _ = self.fixture()
                case.recipe = storage_options_recipe("macos")
                fixture = MacOptionFixture(case, object(), SimpleNamespace(uid=os.getuid()), original.environment, {})
                with patch.object(fixture, "resources", return_value=([], [], inventory)):
                    fixture.call("prepare")
                    self.assertFalse(fixture.closed())
                    if extra:
                        (fixture.source.parent / extra).touch()
                    case.status = "FAIL"
                    self.assertEqual(fixture.cleanup(inventory)["clean"], extra is None)
                    self.assertEqual(case.status, "FAIL")

    def test_mac_v08_retains_an_unencrypted_fixture_and_fails_the_native_assertion(self):
        case, frontend, original, _, _, inventory, _ = self.fixture()
        case.recipe = storage_options_recipe('macos')
        fixture = MacOptionFixture(case, object(), SimpleNamespace(uid=os.getuid()), original.environment, {})
        encryption = case.work / 'image.plist'
        encryption.write_bytes(plistlib.dumps({'encrypted': False}))
        case.operation.return_value = {'status': 'completed', 'exit': 0, 'log': encryption}

        def create(_action, image, *_args):
            Path(image).write_bytes(b'plain image')
            Path(image).chmod(0o600)

        frontend.command.side_effect = create
        with patch.object(fixture, 'resources', return_value=([], [], inventory)), \
             self.assertRaisesRegex(CaseFailed, 'options-original-file-closed'):
            exercise_options(case, frontend, fixture)
        self.assertTrue(fixture.uncertain)
        self.assertFalse(fixture.cleanup(inventory)['clean'])
        self.assertTrue(fixture.source.exists())
        case.private_operation.assert_not_called()
        self.assertEqual(case.add_evidence.call_args.args[0], 'options-original-file-closed-observation-error')

    def test_a_valid_refusal_still_fails_if_the_native_state_changed(self):
        case, frontend, fixture, _, capture, inventory, _ = self.fixture()
        capture.side_effect = [(None, inventory), (None, inventory | {'mounts': ['foreign']})]
        with self.assertRaisesRegex(CaseFailed, 'readonly-native-state-preserved'):
            exercise_options(case, frontend, fixture)
        self.assertTrue(fixture.uncertain)
        case.private_operation.assert_called_once()

    def test_a_generic_error_fails_without_making_the_original_fixture_uncertain(self):
        case, frontend, fixture, _, _, _, terminal = self.fixture()
        case.private_operation.return_value = terminal | {'diagnostics': {}}
        with self.assertRaisesRegex(CaseFailed, 'readonly-diagnostic'):
            exercise_options(case, frontend, fixture)
        self.assertFalse(fixture.uncertain)
