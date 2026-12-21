import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.storage.storage_duplicate import ALIAS, TARGET, dragonfly_hardlink_inventory_matches, observe_file_duplicate_opens
from lurker_lab.suites.storage.storage_duplicate_recipe import DUPLICATE_ASSERTIONS, linux_duplicate_recipe
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_payload import PayloadMismatch


class LinuxDuplicateControls(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.parent = Path(root).resolve()
        self.image = self.parent / 'image'
        self.image.write_bytes(b'initial ciphertext')
        self.image.chmod(0o600)
        self.original = storage_source_record(self.image.stat())
        recipe = linux_duplicate_recipe('debian')
        offset = next(index for index, row in enumerate(recipe['assertions']) if row['id'] == DUPLICATE_ASSERTIONS[0])
        self.case = Mock(recipe=recipe, status='PASS', retained=[], work=self.parent, steps=recipe['assertions'][:offset])
        self.case.check.side_effect = self.check
        mount = {'mount_id': 123}
        self.guard = MagicMock()
        self.guard.__enter__.return_value = self.guard
        self.guard.check.return_value = mount
        self.fixture = SimpleNamespace(case=self.case, uncertain=False,
            identity=SimpleNamespace(host_id='debian', system='Linux', uid=os.getuid()), inputs=object(), environment={},
            claim={'image': str(self.image), 'source': self.original, 'source_parent': str(self.parent),
                   'source_parent_identity': mount_root_metadata(self.parent.stat())},
            state={'status': 'open', 'next_phase': 0, 'current_chain': {'mount': mount}},
            mount_guard=Mock(return_value=self.guard))
        self.frontend = SimpleNamespace(last_dispatched='open-write', next_action=2, state={}, command_argv=Mock(
            side_effect=lambda _action, image, target: ['lurker', 'mount', '--method', 'luks2', image, target]))
        self.inventory = {'valid': True, 'mounts': [mount], 'devices': ['loop0']}
        self.payload = {'all_bytes_match': True, 'files': {'example': {'sha256': 'a' * 64}}}
        self.inputs = {'example': b'pinned payload'}
        module = 'lurker_lab.suites.storage.storage_duplicate.'
        self.capture = self.enterContext(patch(module + 'capture_storage', return_value=(None, self.inventory)))
        self.snapshot = self.enterContext(patch(module + 'protected_payload_snapshot', return_value=self.payload))
        self.load = self.enterContext(patch(module + 'load_payload_inputs', return_value=self.inputs))
        self.enterContext(patch(module + 'installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}))
        self.terminal = {'status': 'completed', 'protocol_valid': True, 'exit': 1, 'argv': [], 'duration_ms': 1,
                         'published_log': 'logs/private.txt', 'diagnostics': {'loop-already-attached': True}}
        self.case.private_operation.return_value = self.terminal

    def check(self, name, result, **_metadata):
        if not result:
            raise CaseFailed(name)

    def run_case(self):
        observe_file_duplicate_opens(self.case, self.frontend, self.fixture, self.parent)

    def test_original_and_real_alias_use_a_separate_empty_destination_without_credentials(self):
        def observe(label, argv, *_args, **kwargs):
            image, target = map(Path, argv[-2:])
            self.assertEqual(target, self.parent / TARGET)
            self.assertEqual(list(target.iterdir()), [])
            self.assertEqual(kwargs, {'timeout_seconds': 90})
            if label == 'duplicate-original':
                self.assertEqual(image, self.image)
                self.assertEqual(image.stat().st_nlink, 1)
            else:
                self.assertEqual(image, self.parent / ALIAS)
                self.assertTrue(image.samefile(self.image))
                self.assertEqual(image.stat().st_nlink, 2)
            return self.terminal
        self.case.private_operation.side_effect = observe
        self.run_case()
        self.assertEqual(self.case.private_operation.call_count, 2)
        self.assertEqual(self.capture.call_count, 3)
        self.assertEqual(self.snapshot.call_count, 3)
        self.load.assert_called_once_with(str(self.parent))
        self.assertTrue(all(call.args[1] is self.inputs for call in self.snapshot.call_args_list))
        self.assertEqual(tuple(call.args[0] for call in self.case.check.call_args_list), DUPLICATE_ASSERTIONS)
        self.assertEqual(list(self.parent.iterdir()), [self.image])
        self.assertEqual(storage_source_record(self.image.stat()), self.original)
        self.assertFalse(self.fixture.uncertain)

    def test_tracked_session_diagnostic_matches_only_the_original_file(self):
        from lurker_lab.suites.bsd.bsd_veracrypt_refusal import bsd_veracrypt_refusal_recipe
        from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
        from lurker_lab.suites.storage.storage_duplicate_recipe import bsd_duplicate_recipe
        for recipe in (linux_duplicate_recipe('debian'), bsd_duplicate_recipe('dragonflybsd'),
                       bsd_veracrypt_refusal_recipe('dragonflybsd', 'V05')):
            messages = recipe['parameters']['private_diagnostics']
            for label, expected in (('duplicate-original', True), ('duplicate-hardlink', False)):
                with self.subTest(key=recipe['key'], label=label):
                    check = terminal_diagnostics(b'lurker: Session is already mounted.', messages[label])
                    self.assertEqual(any(check.values()), expected)
                    self.assertFalse(any(terminal_diagnostics(b'lurker: mount failed', messages[label]).values()))

    def test_generic_error_fails_and_leaves_original_safe_for_normal_close(self):
        self.case.private_operation.return_value = self.terminal | {'diagnostics': {}}
        with self.assertRaisesRegex(CaseFailed, 'duplicate-original-refused'):
            self.run_case()
        self.case.private_operation.assert_called_once()
        self.assertEqual(list(self.parent.iterdir()), [self.image])
        self.assertFalse(self.fixture.uncertain)

    def test_netbsd_duplicate_attempts_keep_the_original_sidecar_and_use_a_short_target(self):
        from lurker_lab.suites.storage.storage_duplicate_recipe import bsd_duplicate_recipe

        self.fixture.identity = SimpleNamespace(host_id='netbsd', system='NetBSD', uid=os.getuid())
        self.case.recipe = bsd_duplicate_recipe('netbsd')
        offset = next(index for index, row in enumerate(self.case.recipe['assertions']) if row['id'] == DUPLICATE_ASSERTIONS[0])
        self.case.steps = self.case.recipe['assertions'][:offset]
        sidecar = self.parent / 'image.cgdparams'
        sidecar.write_bytes(b'private fixture')
        profile = {'sha256': 'a' * 64}
        self.fixture.claim.update(gid=os.getgid(), profile={'sidecar': profile})

        def reject(_label, argv, *_args, **_kwargs):
            self.assertEqual(Path(argv[-1]), self.parent / 'dup')
            self.assertEqual(sidecar.read_bytes(), b'private fixture')
            return self.terminal | {'diagnostics': {'native-session-held': True}}

        self.case.private_operation.side_effect = reject
        with patch('lurker_lab.suites.storage.storage_duplicate.read_cgd_sidecar', return_value=profile) as observe:
            self.run_case()
        self.assertEqual(observe.call_count, 4)
        self.assertEqual(set(self.parent.iterdir()), {self.image, sidecar})

    def test_luks1_fixture_requires_its_own_duplicate_case(self):
        self.fixture.claim['luks_format'] = 'luks1'
        with self.assertRaisesRegex(ValueError, 'original open native file vault'):
            self.run_case()
        self.case.private_operation.assert_not_called()

        self.case.recipe = linux_duplicate_recipe('debian', backend='luks1')
        self.case.steps = self.case.recipe['assertions'][:len(self.case.steps)]
        self.frontend.command_argv.side_effect = lambda _action, image, target: [
            'lurker', 'mount', '--method', 'luks1', image, target]
        self.run_case()
        self.assertEqual([call.args[1][3] for call in self.case.private_operation.call_args_list], ['luks1', 'luks1'])
        self.assertEqual(list(self.parent.iterdir()), [self.image])
        self.assertFalse(self.fixture.uncertain)

    def test_dragonfly_hardlink_may_change_only_the_original_vnode_display_path(self):
        from lurker_lab.suites.storage.storage_duplicate_recipe import bsd_duplicate_recipe

        self.fixture.identity = SimpleNamespace(host_id='dragonflybsd', system='DragonFly', uid=os.getuid())
        self.case.recipe = bsd_duplicate_recipe('dragonflybsd')
        self.case.steps = self.case.recipe['assertions'][:len(self.case.steps)]
        self.fixture.claim['luks_format'] = 'luks1'
        self.fixture.state['current_chain']['vnode'] = {'unit': 4, 'path': '/dev/vn4', 'source': str(self.image),
                                                        **{key: self.original[key] for key in ('device', 'inode')}}
        original = {'device': 'vn4',
                    'observation': f"vn4: covering {self.image} on #B255:0x0, inode {self.original['inode']}"}
        other = {'device': 'vn5', 'observation': 'vn5: not in use'}
        before = self.inventory | {'vnodes': [original, other]}
        alias = original | {'observation': original['observation'].replace(str(self.image), str(self.parent / ALIAS), 1)}
        after = before | {'vnodes': [alias, other]}
        vnode = self.fixture.state['current_chain']['vnode']
        source = self.original | {'path': str(self.image)}
        wrong = alias | {'observation': alias['observation'] + '0'}
        self.assertFalse(dragonfly_hardlink_inventory_matches(
            before, after | {'vnodes': [wrong, other]}, vnode, source, str(self.parent / ALIAS),
        ))
        self.assertFalse(dragonfly_hardlink_inventory_matches(
            before, after | {'vnodes': [alias]}, vnode, source, str(self.parent / ALIAS),
        ))
        self.capture.side_effect = [(None, before), (None, before), (None, after)]
        self.run_case()
        self.assertEqual(list(self.parent.iterdir()), [self.image])
        self.assertFalse(self.fixture.uncertain)

    def test_unexpected_native_resources_preserve_the_original_and_alias(self):
        self.capture.side_effect = [(None, self.inventory), (None, self.inventory),
                                    (None, self.inventory | {'devices': ['loop0', 'loop1']})]
        with self.assertRaisesRegex(CaseFailed, 'duplicate-hardlink-original-mount-stable'):
            self.run_case()
        self.assertTrue(self.fixture.uncertain)
        self.assertTrue((self.parent / ALIAS).samefile(self.image))
        self.assertTrue((self.parent / TARGET).is_dir())

    def test_changed_plaintext_fails_the_payload_assertion_on_the_preserved_mount(self):
        self.snapshot.side_effect = [self.payload, PayloadMismatch({'byte_match': False})]
        with self.assertRaisesRegex(CaseFailed, 'duplicate-original-payload-unchanged'):
            self.run_case()
        self.assertTrue(self.fixture.uncertain)
        self.case.private_operation.assert_called_once()
