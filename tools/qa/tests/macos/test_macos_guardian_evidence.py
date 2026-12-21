from pathlib import Path
import unittest
from unittest.mock import patch

from lurker_lab.suites.macos.macos_guardian_evidence import guardian_capabilities, guardian_ready, mount_record, registry_path


class MacGuardianEvidenceControls(unittest.TestCase):
    def test_cache_uses_the_verified_system_link(self):
        cache = '/var/folders/user/C'
        physical = Path('/private/var/folders/user/C')
        with (patch('subprocess.check_output', return_value=cache + '\n'),
              patch('lurker_lab.suites.macos.macos_guardian_evidence.case_directory', return_value=physical) as resolve):
            self.assertEqual(registry_path(), physical / 'lurker-run/filesystems')
            resolve.assert_called_once_with(cache)

    def test_only_v2_with_host_regular_file_and_terminal_exit_is_admitted(self):
        record = {'macos_guardian_protocol': 2, 'regular_source': True, 'mapped_source': False,
                  'caller_protocol': 1, 'fresh_root_protocol': 1, 'terminal_exit_protocol': 1}
        self.assertTrue(guardian_capabilities(record))
        self.assertFalse(guardian_capabilities(record | {'mapped_source': True}))
        self.assertFalse(guardian_capabilities(record | {'terminal_exit_protocol': True}))

    def test_exact_native_mount_path_and_single_row_are_required(self):
        a = 'native-lkl-btrfs on /case/mount (macfuse, local, nodev)'
        b = 'native-lkl-btrfs on /case/mount-other (macfuse, local, nodev)'
        self.assertEqual(mount_record(a + '\n' + b, '/case/mount'), a)
        self.assertIsNone(mount_record(b, '/case/mount'))
        with self.assertRaises(ValueError):
            mount_record(a + '\n' + a, '/case/mount')

    def test_v2_ready_reply_binds_filesystem_process_driver_and_decrypted_inode(self):
        frame = bytearray(512)
        frame[:8] = b'LFG2\0\x02\0\x20'
        evidence = {'filesystem': 'xfs', 'pid': 88, 'provider_identity': (12, 4), 'provider_bytes': 1500000,
                    'driver': {'sha256': '11' * 32}}
        for offset, width, value in ((8, 4, 512), (12, 2, 2), (104, 8, 501), (112, 8, 88), (176, 8, 12),
                                     (184, 8, 4), (192, 8, 1500000), (208, 4, 1), (212, 4, 2),
                                     (216, 8, 34), (224, 8, 56)):
            frame[offset:offset + width] = value.to_bytes(width, 'big')
        frame[248:280] = bytes.fromhex(evidence['driver']['sha256'])
        self.assertEqual(guardian_ready(bytes(frame), evidence, 501)['fsid'], [34, 56])
        for altered in ({'filesystem': 'btrfs'}, {'pid': 77}, {'provider_identity': (12, 5)},
                        {'driver': {'sha256': '22' * 32}}):
            with self.assertRaises(ValueError):
                guardian_ready(bytes(frame), evidence | altered, 501)
