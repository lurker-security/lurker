from datetime import timedelta
import hashlib
from pathlib import Path
import plistlib
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.macos.macos_directory_storage import MacDirectoryStorage, macos_directory_storage_recipe
from lurker_lab.suites.macos.macos_image_case import MacImageLifecycle, payload_digest
from lurker_lab.suites.macos.macos_image_recipe import macos_image_recipe
from lurker_lab.suites.macos.macos_image_storage import MacImageStorage, macos_image_storage_recipe
from lurker_lab.suites.macos.macos_keyfile_case import ENGINE
from lurker_lab.suites.macos.macos_partition_storage import macos_partition_storage_recipe
from lurker_lab.suites.macos.macos_veracrypt_storage import (
    MacNTFSVeraCryptStorage, MacZFSVeraCryptStorage, macos_veracrypt_storage_recipe,
)
from test_schema import plan


class MacImageCaseControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def case(self, backend, *, recipe=None):
        recipe = recipe or macos_image_recipe(backend)
        planned = {name: recipe[name] for name in ('key', 'id', 'host', 'suite', 'requires')}
        planned.update(recipe_sha256=hashlib.sha256(json_bytes(recipe)).hexdigest(),
                       assertions=[step['id'] for step in recipe['assertions']])
        frozen = plan()
        frozen.update(created=utc_text(utc_now()), deadline=utc_text(utc_now() + timedelta(minutes=1)),
                      plan=[planned], hosts=['macos'])
        return Case(frozen, planned, recipe, '1' * 64, self.root / 'results', self.root / 'work', '2' * 64)

    def run_image(self, backend, *, bad_read=False, unavailable_mount=False):
        case = self.case(backend)
        inputs = SimpleNamespace(environment={})
        with patch('lurker_lab.suites.macos.macos_image_case.installed_candidate',
                   side_effect=lambda current, _: current.check('installed-artifact-match', True) and '/candidate/lurker'):
            lifecycle = MacImageLifecycle(case, inputs, {}, backend)
        actions = []
        record = {'uuid': 'first-uuid', 'volume': 'disk3s1'}

        def terminal(label, action, args, passphrase):
            self.assertNotIn(passphrase.decode(), args)
            if action == 'create':
                self.assertEqual(args[:2], ['--filesystem', 'apfs'])
                Path(args[2]).write_bytes(b'case image fixture')
                Path(args[2]).chmod(0o600)
            actions.append(label)
            case.check(label + '-terminal-protocol', True)
            case.check(label + '-exit', 0)

        def native(label, args, *, cleanup=False):
            actions.append(label)
            return plistlib.dumps({'encrypted': backend == 'apple'})

        def observe(label, *, cleanup=False):
            actions.append(label)
            if unavailable_mount:
                raise ValueError('mount association unavailable')
            return dict(record)

        def close(identifier, argv, *_):
            self.assertEqual(argv[1:], ['close', '--method', backend, lifecycle.mountpoint])
            actions.append(identifier)
            return case.check(identifier, 0)

        def payload(mountpoint, volume, *, write=False):
            self.assertEqual(mountpoint, lifecycle.mountpoint)
            self.assertEqual(volume, record['volume'])
            return '0' * 64 if bad_read and not write else case.recipe['parameters']['payload_sha256']

        def detached(label, *, cleanup=False):
            if label == 'final-inventory' and (bad_read or unavailable_mount):
                return False
            return label != 'released-inventory' or not unavailable_mount

        with patch.object(lifecycle, 'terminal', side_effect=terminal), patch.object(lifecycle, 'native', side_effect=native), \
             patch.object(lifecycle, 'inventory', return_value={}), patch.object(lifecycle, 'detached', side_effect=detached), \
             patch.object(lifecycle, 'observe', side_effect=observe), \
             patch.object(case, 'command', side_effect=close), \
             patch('lurker_lab.suites.macos.macos_image_case.payload_digest', side_effect=payload):
            result = case.run(lambda _: lifecycle.run())
        return lifecycle, result, actions

    def test_apple_image_reopens_and_checks_payload(self):
        lifecycle, result, actions = self.run_image('apple')
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['cleanup'], 'clean')
        self.assertFalse(lifecycle.source.exists())
        self.assertEqual(actions, ['create', 'outer-encryption', 'open', 'opened', 'close-before',
                                   'close-exit', 'reopen', 'reopened', 'final-close-before', 'final-close-exit'])

    def test_v01_missing_filesystem_tools_leave_no_native_image_to_retain(self):
        for filesystem in ('ntfs', 'zfs'):
            with self.subTest(filesystem=filesystem):
                case = self.case('apple', recipe=macos_image_storage_recipe('apple', filesystem))
                inputs = SimpleNamespace(environment={})
                identity = SimpleNamespace(sudo='/usr/bin/sudo')
                with (patch('lurker_lab.suites.macos.macos_image_case.installed_candidate',
                            side_effect=lambda current, _: current.check('installed-artifact-match', True)),
                      patch('lurker_lab.suites.macos.macos_image_storage.administrator_python'),
                      patch('lurker_lab.suites.macos.macos_image_storage.prepare_storage_case_inputs',
                            side_effect=lambda current, _: current.check('pinned-inputs-match', True))):
                    lifecycle = MacImageStorage(case, inputs, {}, identity, None, None)

                def inventory(label, *, cleanup=False):
                    if cleanup:
                        case.cleanup_operation(label, [], case.work, {})
                    return {}

                with (patch.object(lifecycle, 'inventory', side_effect=inventory),
                      patch.object(lifecycle, 'native', return_value=b''),
                      patch.object(lifecycle, 'create_image') as create,
                      patch('lurker_lab.suites.macos.macos_zfs_vault.trusted_path', side_effect=ValueError('unavailable'))):
                    result = case.run(lambda _: lifecycle.run())
                self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'not-needed'))
                self.assertEqual([step['id'] for step in result['steps']],
                                 ['installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable'])
                self.assertEqual(case.retained, [])
                self.assertFalse(lifecycle.source.parent.exists())
                create.assert_not_called()

    def test_v01_veracrypt_missing_tools_block_before_creating_a_fixture(self):
        module = 'lurker_lab.suites.macos.macos_veracrypt_storage'
        for filesystem, storage in (('ntfs', MacNTFSVeraCryptStorage), ('zfs', MacZFSVeraCryptStorage)):
            with self.subTest(filesystem=filesystem):
                case = self.case('veracrypt', recipe=macos_veracrypt_storage_recipe(filesystem))
                inputs = SimpleNamespace(environment={}, tools={'cc': '/usr/bin/cc'})
                state = {'installed': {'files': {ENGINE: {'sha256': '3' * 64}}}}
                with patch('lurker_lab.suites.macos.macos_image_case.installed_candidate',
                           side_effect=lambda current, _: current.check('installed-artifact-match', True)
                           and '/candidate/Contents/MacOS/lurker'):
                    lifecycle = storage(case, inputs, state)
                case.check('pinned-inputs-match', True)
                lifecycle.mount_parent = lifecycle.source.parent / 'plain'
                lifecycle.mountpoint = str(lifecycle.mount_parent / 'mount')
                lifecycle.sudo = '/usr/bin/sudo'

                def inventory(label, *, cleanup=False):
                    if cleanup:
                        case.cleanup_operation(label, [], case.work, {})
                    return {}

                with (patch.object(lifecycle, 'inventory', side_effect=inventory),
                      patch.object(lifecycle, 'listing', return_value=[]),
                      patch.object(lifecycle, 'native', return_value=b''),
                      patch.object(lifecycle, 'terminal') as terminal,
                      patch(module + '.registry_sessions', return_value=[]),
                      patch(module + '.case_mount_probe', return_value=(None, None)) as probe,
                      patch('lurker_lab.suites.macos.macos_zfs_vault.trusted_path', side_effect=ValueError('unavailable'))):
                    result = case.run(lambda _: lifecycle.run())
                self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'not-needed'))
                self.assertEqual([step['id'] for step in result['steps']],
                                 ['installed-artifact-match', 'pinned-inputs-match',
                                  'native-inventory-readable', 'engine-baseline-readable'])
                self.assertEqual(case.retained, [])
                self.assertFalse(lifecycle.source.parent.exists())
                probe.assert_not_called()
                terminal.assert_not_called()

    def test_v02_missing_backing_tools_block_before_creating_a_fixture(self):
        module = 'lurker_lab.suites.macos.macos_directory_storage'
        for filesystem in ('ntfs', 'zfs'):
            with self.subTest(filesystem=filesystem):
                case = self.case('cryfs', recipe=macos_directory_storage_recipe('cryfs', filesystem))
                inputs = SimpleNamespace(environment={}, tools={'cc': '/usr/bin/cc'})
                identity = SimpleNamespace(sudo='/usr/bin/sudo')
                with (patch('lurker_lab.suites.macos.macos_image_case.installed_candidate',
                            side_effect=lambda current, _: current.check('installed-artifact-match', True)),
                      patch(module + '.administrator_python'),
                      patch(module + '.prepare_storage_case_inputs',
                            side_effect=lambda current, _: current.check('pinned-inputs-match', True))):
                    lifecycle = MacDirectoryStorage(case, inputs, identity, {'installed': {}}, None, None)

                def native(label, argv, *, cleanup=False):
                    if cleanup:
                        case.cleanup_operation(label, argv, case.work, {})
                    return b''

                with (patch.object(lifecycle, 'inventory', return_value={}),
                      patch.object(lifecycle, 'native', side_effect=native),
                      patch.object(lifecycle, 'terminal') as terminal,
                      patch(module + '.case_mount_probe', return_value=(None, None)) as probe,
                      patch('lurker_lab.suites.macos.macos_plain_zfs.administrator_file', side_effect=ValueError('unavailable'))):
                    result = case.run(lambda _: lifecycle.run())
                self.assertEqual((result['status'], result['reason'], result['cleanup']), ('BLOCKED', 'setup', 'not-needed'))
                self.assertEqual([step['id'] for step in result['steps']],
                                 ['installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable'])
                self.assertEqual(case.retained, [])
                self.assertFalse(lifecycle.image.source.parent.exists())
                probe.assert_not_called()
                terminal.assert_not_called()

    def test_payload_failure_closes_only_its_original_verified_volume(self):
        _, result, actions = self.run_image('apple', bad_read=True)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'reopened-payload-digest')
        self.assertEqual(result['cleanup'], 'clean')
        self.assertEqual(actions[-2:], ['reconcile-mounted', 'closed-volume'])

    def test_unidentified_mount_keeps_the_case_for_reconciliation(self):
        lifecycle, result, actions = self.run_image('apple', unavailable_mount=True)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['id'], 'mounted-volume-identified')
        self.assertEqual(result['cleanup'], 'retained')
        self.assertTrue(lifecycle.source.exists())
        self.assertNotIn('closed-volume', actions)

    def test_device_uses_apple_method_with_volume_encryption(self):
        recipe = macos_partition_storage_recipe('apple')
        self.assertEqual(recipe['parameters']['filesystem'], 'apfs')
        self.assertTrue(recipe['parameters']['volume_encrypted'])
        self.assertIn('/apple/apfs/inner/device/', recipe['key'])

    def test_payload_rejects_a_directory_on_a_different_device_before_writing(self):
        with patch('lurker_lab.suites.macos.macos_image_case.os.stat',
                   return_value=SimpleNamespace(st_mode=0o060600, st_rdev=-1)) as observed:
            with self.assertRaisesRegex(ValueError, 'held mount descriptor'):
                payload_digest(str(self.root), 'disk3s1', write=True)
            observed.assert_called_once_with('/dev/disk3s1', follow_symlinks=False)
        self.assertFalse((self.root / 'm01-proof.txt').exists())
