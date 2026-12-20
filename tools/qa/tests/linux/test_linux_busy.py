import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.storage_busy import observe_busy_close
from lurker_lab.suites.storage.storage_busy_recipe import BUSY_CLOSE_ASSERTIONS, bsd_busy_recipe, linux_busy_recipe
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend


class LinuxBusyControls(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)
        image = root / 'image'
        image.write_bytes(b'original ciphertext')
        self.mountpoint = root / 'mount'
        self.mountpoint.mkdir()
        descriptor = os.open(self.mountpoint, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        mount = {'mount_id': '123', 'root': mount_root_metadata(self.mountpoint.stat())}
        self.guard = MagicMock(descriptor=descriptor)
        self.guard.__enter__.return_value = self.guard
        self.guard.check.return_value = mount
        recipe = linux_busy_recipe('debian')
        offset = next(index for index, row in enumerate(recipe['assertions']) if row['id'] == BUSY_CLOSE_ASSERTIONS[0])
        self.case = Mock(recipe=recipe, status='PASS', retained=[], work=root, steps=recipe['assertions'][:offset])
        self.case.check.side_effect = self.check
        self.fixture = SimpleNamespace(case=self.case, uncertain=False,
            identity=SimpleNamespace(host_id='debian'), inputs=object(), environment={},
            claim={'image': str(image), 'source': storage_source_record(image.stat()), 'mountpoint': str(self.mountpoint)},
            state={'status': 'open', 'next_phase': 0, 'current_chain': {'mount': mount}},
            mount_guard=Mock(return_value=self.guard))
        self.argv = ['/usr/lib/lurker/bin/lurker', 'unmount', str(self.mountpoint)]
        self.frontend = SimpleNamespace(last_dispatched='open-write', next_action=2, state={},
                                        command_argv=Mock(return_value=self.argv))
        self.inventory = {'valid': True, 'mounts': [mount], 'devices': ['loop0']}
        payload = {'all_bytes_match': True, 'files': {'example': {'sha256': 'a' * 64}}}
        module = 'lurker_lab.suites.storage.storage_busy.'
        self.capture = self.enterContext(patch(module + 'capture_storage', return_value=(None, self.inventory)))
        self.snapshot = self.enterContext(patch(module + 'protected_payload_snapshot', return_value=payload))
        self.enterContext(patch(module + 'load_payload_inputs', return_value={'example': b'pinned payload'}))
        self.enterContext(patch(module + 'installed_package_unchanged', return_value={'bytes_match': True, 'admin_owned': True}))
        self.terminal = {'status': 'completed', 'protocol_valid': True, 'exit': 1, 'argv': self.argv, 'duration_ms': 1,
                         'published_log': 'logs/private.txt', 'diagnostics': {'unmount-refused': True, 'target-busy': True}}
        self.case.private_operation.return_value = self.terminal

    def check(self, name, result, **_metadata):
        if not result:
            raise CaseFailed(name)

    def run_case(self):
        observe_busy_close(self.case, self.frontend, self.fixture, self.case.work)

    def test_consumer_is_inside_the_mount_only_during_the_refused_normal_close(self):
        def refuse(label, argv, cwd, *_args, **kwargs):
            self.assertEqual(label, 'busy-close')
            self.assertEqual(Path.cwd(), self.mountpoint)
            self.assertEqual(cwd, self.mountpoint.parent)
            self.assertEqual(argv, self.argv)
            self.assertEqual(kwargs, {'timeout_seconds': 90})
            return self.terminal
        self.case.private_operation.side_effect = refuse
        self.run_case()
        self.assertEqual(os.getcwd(), self.cwd)
        self.assertFalse(self.fixture.uncertain)
        self.assertEqual(self.snapshot.call_count, 2)
        self.guard.__exit__.assert_called_once()
        self.assertEqual(tuple(call.args[0] for call in self.case.check.call_args_list), BUSY_CLOSE_ASSERTIONS)

    def test_wrong_refusal_restores_cwd_and_preserves_normal_cleanup(self):
        self.case.private_operation.return_value = self.terminal | {'diagnostics': {'unmount-refused': True}}
        with self.assertRaisesRegex(CaseFailed, 'busy-close-refused'):
            self.run_case()
        self.assertEqual(os.getcwd(), self.cwd)
        self.assertFalse(self.fixture.uncertain)

    def test_luks1_busy_case_requires_its_original_format_and_uses_normal_close(self):
        self.fixture.claim['luks_format'] = 'luks1'
        with self.assertRaisesRegex(ValueError, 'original open native fixture'):
            self.run_case()
        self.case.private_operation.assert_not_called()

        self.case.recipe = linux_busy_recipe('debian', backend='luks1')
        self.case.steps = self.case.recipe['assertions'][:len(self.case.steps)]
        self.run_case()
        self.case.private_operation.assert_called_once()
        self.assertEqual(self.case.private_operation.call_args.args[1], self.argv)
        self.assertEqual(os.getcwd(), self.cwd)
        self.assertFalse(self.fixture.uncertain)

    def test_changed_native_resources_prevent_cleanup_of_an_uncertain_mount(self):
        self.capture.side_effect = [(None, self.inventory), (None, self.inventory | {'mounts': []})]
        with self.assertRaisesRegex(CaseFailed, 'busy-close-native-storage-unchanged'):
            self.run_case()
        self.assertEqual(os.getcwd(), self.cwd)
        self.assertTrue(self.fixture.uncertain)

    def test_command_admission_error_leaves_the_original_mount_available_for_cleanup(self):
        self.frontend.command_argv.side_effect = PermissionError('command not executable')
        with self.assertRaisesRegex(CaseFailed, 'busy-close-fixture-ready'):
            self.run_case()
        self.assertEqual(os.getcwd(), self.cwd)
        self.case.private_operation.assert_not_called()
        self.assertFalse(self.fixture.uncertain)

    def test_configured_close_uses_the_absolute_source_with_explicit_backend_and_noninteractive_sudo(self):
        for host, system, binary, sudo, backend, recipe in (
            ('debian', 'Linux', '/usr/lib/lurker/bin/lurker', '/usr/bin/sudo', 'luks',
             linux_busy_recipe('debian', identifier='R04')),
            ('freebsd', 'FreeBSD', '/usr/local/bin/lurker', '/usr/local/bin/sudo', 'geli', bsd_busy_recipe('freebsd', identifier='R04')),
            ('netbsd', 'NetBSD', '/usr/pkg/bin/lurker', '/usr/pkg/bin/sudo', 'cgd', bsd_busy_recipe('netbsd', identifier='R04')),
            ('openbsd', 'OpenBSD', '/usr/local/bin/lurker', '/usr/local/bin/sudo', 'softraid', bsd_busy_recipe('openbsd', identifier='R04')),
        ):
            with self.subTest(host=host):
                self.check_configured_close(host, system, binary, sudo, backend, recipe)

    def check_configured_close(self, host, system, binary, sudo, backend, recipe):
        self.case.recipe = recipe
        offset = next(index for index, row in enumerate(recipe['assertions']) if row['id'] == BUSY_CLOSE_ASSERTIONS[0])
        self.case.steps = recipe['assertions'][:offset]
        self.frontend.case = self.case
        self.frontend.binary = binary
        self.frontend.identity = self.fixture.identity = SimpleNamespace(host_id=host, system=system, sudo=sudo)
        self.frontend.command_argv.side_effect = lambda *args: CliStorageFrontend.command_argv(self.frontend, *args)
        expected = [sudo, '-n', '--', self.frontend.binary, 'close', '--timeout', '30', '--method', 'luks2' if backend == 'luks' else backend,
                    '--', self.fixture.claim['image']]
        self.case.private_operation.return_value = self.terminal | {'argv': expected}
        module = 'lurker_lab.suites.storage.storage_cli_frontend.'
        with (patch(module + system.lower() + '_root_path', return_value=Path(sudo)),
              patch(module + 'os.access', return_value=True) as access,
              patch(module + 'administrator_file', side_effect=PermissionError('execute-only sudo'))):
            self.run_case()
            clean_argv = self.frontend.command_argv('close-verify', self.fixture.claim['image'], str(self.mountpoint))
        access.assert_called_with(Path(sudo), os.X_OK)
        self.assertEqual(self.case.private_operation.call_args.args[1], expected)
        self.assertEqual(clean_argv, expected)
        self.assertFalse(self.fixture.uncertain)
