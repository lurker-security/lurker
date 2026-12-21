"""Verify that only the assigned directory mount can receive the payload."""

import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.linux.linux_directory_access import observe_unrelated_directory_access
from lurker_lab.suites.directories.directory_payload import directory_payload
from lurker_lab.suites.directories.directory_payload_case import directory_payload_receipt


class DirectoryPayloadTests(unittest.TestCase):
    def test_plain_or_other_fuse_mount_is_refused_before_reading_inputs(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            expected = {'mountpoint': str(work / 'payload/mount'), 'filesystem': 'fuse.cryfs', 'readonly': False}
            with (patch('platform.system', return_value='Linux'),
                  patch('lurker_lab.suites.directories.directory_payload.load_payload_inputs') as inputs):
                for wrong_mount in (expected | {'filesystem': 'btrfs'}, expected | {'mountpoint': str(work)},
                                    expected | {'readonly': True}):
                    with self.assertRaisesRegex(ValueError, 'assigned writable FUSE mount'):
                        directory_payload({'schema': 1, 'work': str(work), 'phase': 'write', 'mount': wrong_mount})
            inputs.assert_not_called()

    def test_namespace_uses_the_original_login_and_write_phase_inputs(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            mount = {'mountpoint': str(work / 'payload/mount'), 'filesystem': 'fuse.cryfs', 'readonly': False}
            receipt = {'status': 'PASS', 'phase': 'namespace'}
            with (patch('platform.system', return_value='Linux'),
                  patch('lurker_lab.suites.directories.directory_payload.load_payload_inputs', return_value={'page.txt': b'p'}),
                  patch('lurker_lab.suites.directories.directory_payload.MountGuard') as original,
                  patch('lurker_lab.suites.directories.directory_payload.run_namespace_phase', return_value=receipt) as phase):
                actual = directory_payload({'schema': 1, 'work': str(work), 'phase': 'namespace', 'mount': mount})
            original.assert_called_once_with(mount['mountpoint'], mount, os.getuid())
            phase.assert_called_once_with(original.return_value.__enter__.return_value, {'page.txt': b'p'}, 'write',
                                          work / 'directory-payload-namespace')
            self.assertEqual(actual, {'schema': 1, 'pid': os.getpid(), 'uid': os.getuid(), 'gid': os.getgid(), 'receipt': receipt})

    def test_bsd_payload_requires_the_assigned_native_mount_probe(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            mount = {'mountpoint': str(work / 'payload/mount'), 'filesystem': 'fuse', 'readonly': False}
            request = {'schema': 1, 'work': str(work), 'phase': 'verify', 'mount': mount,
                       'compiled': {'system': 'NetBSD'}, 'vault': '/private/assigned-vault'}
            receipt = {'status': 'PASS', 'phase': 'verify'}
            prefix = 'lurker_lab.suites.directories.directory_payload.'
            with (patch('platform.system', return_value='NetBSD'), patch(prefix + 'directory_workload_guard') as native,
                  patch(prefix + 'load_payload_inputs', return_value={'page.txt': b'p'}) as inputs,
                  patch(prefix + 'run_payload_phase', return_value=receipt) as phase):
                with self.assertRaisesRegex(ValueError, 'assigned native caller'):
                    directory_payload({key: value for key, value in request.items() if key != 'compiled'})
                inputs.assert_not_called()
                actual = directory_payload(request)
            native.assert_called_once_with(request, 'NetBSD')
            phase.assert_called_once_with(native.return_value.__enter__.return_value, {'page.txt': b'p'}, 'verify',
                                          work / 'directory-payload-verify')
            self.assertEqual(actual['receipt'], receipt)

    def test_the_receipt_preserves_the_first_failed_namespace_action(self):
        mount = {'mount_id': '67'}
        entries = [{'id': 'protected-before', 'status': 'FAIL', 'mount_before': mount}]
        receipt = {'phase': 'namespace', 'mount': mount, 'uid': 1024, 'gid': 1025, 'actions': entries,
                   'status': 'FAIL', 'first_failure': 'protected-before'}
        envelope = {'schema': 1, 'pid': 34, 'uid': 1024, 'gid': 1025, 'receipt': receipt}
        observed = {'process': {'pid': 34}, 'exit': 1}
        self.assertEqual(directory_payload_receipt(envelope, observed, mount, 'namespace', 1024, 1025), entries)
        with self.assertRaisesRegex(ValueError, 'assigned worker'):
            directory_payload_receipt(envelope | {'pid': 35}, observed, mount, 'namespace', 1024, 1025)
        with self.assertRaisesRegex(ValueError, 'terminal state'):
            directory_payload_receipt(envelope, observed | {'exit': 0}, mount, 'namespace', 1024, 1025)

    def test_confirmed_boot_is_only_admitted_for_openbsd_readback(self):
        with tempfile.TemporaryDirectory() as root:
            request = {'schema': 1, 'work': str(Path(root).resolve()), 'phase': 'verify', 'mount': {},
                       'compiled': {}, 'transaction': 'a' * 32, 'lock': {}, 'confirmed_reboot': True}
            prefix = 'lurker_lab.suites.directories.directory_payload.'
            for system in ('DragonFly', 'OpenBSD'):
                with (self.subTest(system=system), patch('platform.system', return_value=system),
                      patch(prefix + 'directory_workload_guard', side_effect=ValueError('native guard')) as guard):
                    with self.assertRaisesRegex(ValueError, 'assigned native caller'):
                        directory_payload(request | {'phase': 'append'})
                    guard.assert_not_called()
                    if system == 'DragonFly':
                        with self.assertRaisesRegex(ValueError, 'assigned native caller'):
                            directory_payload(request)
                        guard.assert_not_called()
                        continue
                    with self.assertRaisesRegex(ValueError, 'native guard'):
                        directory_payload(request)
                    guard.assert_called_once_with(request, system, allow_confirmed_reboot=True)

    def test_an_unrelated_account_can_traverse_only_the_fixture_parent_during_the_check(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            parent = work / 'payload'
            parent.mkdir(mode=0o700)
            point = parent / 'mount'
            point.mkdir()
            lifecycle = SimpleNamespace(case=Mock(retained=[]), identity=SimpleNamespace(uid=os.getuid()), point=point,
                                        sudo='/usr/bin/sudo', admin='/usr/bin/python3', environment={})

            def operation(label, argv, cwd, environment, timeout_seconds):
                self.assertEqual(cwd, parent)
                self.assertEqual(parent.stat().st_mode, 0o40711)
                self.assertEqual((parent / 'traversal-control').read_bytes(), b'Lurker traversal control\n')
                raise OSError('simulated interruption')

            lifecycle.case.operation.side_effect = operation
            account = SimpleNamespace(pw_uid=65534, pw_gid=65534)
            with self.assertRaisesRegex(OSError, 'simulated interruption'):
                observe_unrelated_directory_access(lifecycle, account)
            self.assertEqual(list(parent.iterdir()), [point])
            self.assertEqual(parent.stat().st_mode, 0o40700)
