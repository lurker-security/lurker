"""Verify that only the assigned directory mount can receive the payload."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux_directory_payload import linux_directory_payload
from lurker_lab.suites.linux_directory_lifecycle import directory_payload_receipt


class LinuxDirectoryPayloadTests(unittest.TestCase):
    def test_plain_or_other_fuse_mount_is_refused_before_reading_inputs(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            expected = {'mountpoint': str(work / 'payload/mount'), 'filesystem': 'fuse.cryfs', 'readonly': False}
            with (patch('platform.system', return_value='Linux'),
                  patch('lurker_lab.suites.linux_directory_payload.load_payload_inputs') as inputs):
                for wrong_mount in (expected | {'filesystem': 'btrfs'}, expected | {'mountpoint': str(work)},
                                    expected | {'readonly': True}):
                    with self.assertRaisesRegex(ValueError, 'assigned writable FUSE mount'):
                        linux_directory_payload({'schema': 1, 'work': str(work), 'phase': 'write', 'mount': wrong_mount})
            inputs.assert_not_called()

    def test_namespace_uses_the_original_login_and_write_phase_inputs(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root).resolve()
            mount = {'mountpoint': str(work / 'payload/mount'), 'filesystem': 'fuse.cryfs', 'readonly': False}
            receipt = {'status': 'PASS', 'phase': 'namespace'}
            with (patch('platform.system', return_value='Linux'),
                  patch('lurker_lab.suites.linux_directory_payload.load_payload_inputs', return_value={'page.txt': b'p'}),
                  patch('lurker_lab.suites.linux_directory_payload.MountGuard') as original,
                  patch('lurker_lab.suites.linux_directory_payload.run_namespace_phase', return_value=receipt) as phase):
                actual = linux_directory_payload({'schema': 1, 'work': str(work), 'phase': 'namespace', 'mount': mount})
            original.assert_called_once_with(mount['mountpoint'], mount, os.getuid())
            phase.assert_called_once_with(original.return_value.__enter__.return_value, {'page.txt': b'p'}, 'write',
                                          work / 'directory-payload-namespace')
            self.assertEqual(actual, {'schema': 1, 'pid': os.getpid(), 'uid': os.getuid(), 'gid': os.getgid(), 'receipt': receipt})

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
