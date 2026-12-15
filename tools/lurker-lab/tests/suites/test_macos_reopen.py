import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.macos.macos_image_recipe import macos_image_recipe
from lurker_lab.suites.macos.macos_reopen import MacReopenLifecycle, macos_reopen_recipe, reopen_boot
from lurker_lab.suites.storage.payload_spec import storage_sources


class MacExtraReopenControls(unittest.TestCase):
    def test_frozen_case_depends_on_matching_m01_and_uses_all_pinned_sources(self):
        for backend in ('apple', 'apfs'):
            with self.subTest(backend=backend):
                recipe = macos_reopen_recipe(backend)
                self.assertEqual(recipe['requires'], [macos_image_recipe(backend)['key']])
                self.assertEqual(recipe['parameters']['inputs'], storage_sources())
                self.assertNotIn('payload_sha256', recipe['parameters'])
                identifiers = [check['id'] for check in recipe['assertions']]
                self.assertLess(identifiers.index('verify-detached'), identifiers.index('extra-terminal-protocol'))
                self.assertLess(identifiers.index('extra-payload-matches'), identifiers.index('extra-close-exit'))
                self.assertEqual(identifiers[-2:], ['final-boot-matched', 'cleanup-complete'])

    def test_reopen_reads_and_records_the_boot_session_uuid(self):
        boot = 'C81E5907-BC84-42B8-A8E3-0042A1B6B619'
        lifecycle = Mock()
        lifecycle.native.return_value = (boot + '\n').encode('ascii')
        self.assertEqual(reopen_boot(lifecycle, 'boot-before'), boot)
        lifecycle.native.assert_called_once_with('boot-before', ['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid'])
        lifecycle.case.add_evidence.assert_called_once_with('boot-before-identity', {'boot_session_uuid': boot})

    def test_additional_reopen_verifies_the_final_payload_and_boot_after_a_close(self):
        lifecycle = object.__new__(MacReopenLifecycle)
        lifecycle.case = Mock()
        lifecycle.identity = SimpleNamespace(boot='C81E5907-BC84-42B8-A8E3-0042A1B6B619')
        lifecycle.source, lifecycle.mountpoint = '/case/payload/vault.dmg', '/case/payload/mount'
        lifecycle.create_image = Mock(return_value='known-volume')
        lifecycle.boot = Mock(side_effect=['C81E5907-BC84-42B8-A8E3-0042A1B6B619', 'C81E5907-BC84-42B8-A8E3-0042A1B6B619'])
        lifecycle.terminal = Mock()
        lifecycle.observe = Mock(side_effect=[{'uuid': 'known-volume', 'volume': f'disk{n}s1'} for n in range(4)])
        lifecycle.payload = Mock()
        lifecycle.close = Mock()
        lifecycle.detached = Mock(return_value=True)
        lifecycle.exercise(b'private test credentials')
        self.assertEqual([item.args for item in lifecycle.payload.call_args_list],
                         [('initial', 'write'), ('append', 'append'), ('verify', 'verify'), ('extra', 'verify')])
        self.assertEqual([item.args[0] for item in lifecycle.close.call_args_list],
                         ['initial-close', 'append-close', 'verify-close', 'extra-close'])
        self.assertEqual([item.args[0] for item in lifecycle.boot.call_args_list], ['boot-before', 'boot-after'])
        lifecycle.case.check.assert_any_call('extra-volume-identified', True)
        lifecycle.case.check.assert_called_with('final-boot-matched', True)

    def test_permission_failure_preserves_the_payload_worker_and_mount_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'tools.zip'
            archive.write_bytes(b'inert pinned suite control')
            log = root / 'observed.log'
            failed = {'status': 'FAIL', 'phase': 'write', 'files': {}, 'mount': {},
                      'first_failure': 'create-directory', 'actions': [{'error_type': 'PermissionError'}]}
            log.write_text(json.dumps(failed))
            lifecycle = object.__new__(MacReopenLifecycle)
            lifecycle.case = Mock(work=root, retained=[])
            lifecycle.case.operation.return_value = {'status': 'completed', 'exit': 1, 'log': str(log),
                                                      'duration_ms': 5, 'published_log': 'logs/probe.txt'}
            lifecycle.inputs = SimpleNamespace(tools_archive=archive, tools_sha256=sha256_file(archive),
                                               tools={'python': '/fixture/python'})
            lifecycle.identity = SimpleNamespace(uid=501)
            lifecycle.environment = {}
            lifecycle.mountpoint = str(root / 'mount')
            lifecycle.payload_inputs = root / 'inputs'
            lifecycle.volume = {'volume': 'disk3s1', 'uuid': 'fixture-volume'}
            permissions = {'uid': 0, 'gid': 0, 'mode': 0o755, 'writable': False}
            with patch('lurker_lab.suites.macos.macos_reopen.mount_permissions', return_value=permissions):
                lifecycle.payload('initial', 'write')
            lifecycle.case.add_evidence.assert_any_call('initial-root-permissions', permissions)
            lifecycle.case.add_evidence.assert_any_call('initial-payload-observation', failed)
            self.assertEqual(lifecycle.case.check.call_args.args, ('initial-payload-matches', False))
