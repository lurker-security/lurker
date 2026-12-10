import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID

from lurker_lab.suites.linux_hammer2_identity import decode_hammer2_superblock, hammer2_header_crc
from lurker_lab.suites.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux_ufs_device_fixture import UFS_DEVICE_BYTES, administrator_ufs_device_source, ufs_device_profile


class UfsDeviceFixtureControls(unittest.TestCase):
    def test_hammer2_header_matches_checksum_and_original_mapper_extent(self):
        data = bytearray(512)
        volume = 512 * 1024**2
        struct.pack_into('<6QI', data, 0, 0x48414d3205172011, 4194304, 71303168, 71303168, 339738624, volume, 2)
        filesystem_id = UUID('b63aa4e6-e2b4-4334-a0fd-f746d2ddcff3')
        data[60] = 1
        data[64:80] = filesystem_id.bytes_le
        struct.pack_into('<Q', data, 192, volume)
        struct.pack_into('<I', data, 508, hammer2_header_crc(data[:508]))
        self.assertEqual(hammer2_header_crc(b'123456789'), 0xe3069283)
        self.assertEqual(decode_hammer2_superblock(bytes(data), volume)['filesystem_id'], str(filesystem_id))
        with self.assertRaisesRegex(ValueError, 'identity or extent'):
            decode_hammer2_superblock(bytes(data), volume - 512)
        data[65] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            decode_hammer2_superblock(bytes(data), volume)

    def test_native_fixture_rejects_caller_supplied_devices_before_native_work(self):
        request = {'schema': 1, 'transaction': 'a'*32, 'lock': {}, 'action': 'prepare', 'device': '/dev/vda'}
        routes = [(filesystem, luks_format) for filesystem in ('ufs1', 'btrfs', 'ext4', 'xfs', 'exfat', 'ntfs', 'hammer2', 'zfs', 'apfs')
                  for luks_format in ('luks1', 'luks2', 'tcrypt')]
        for filesystem, luks_format in routes:
            with self.subTest(filesystem=filesystem, luks_format=luks_format):
                program = administrator_ufs_device_source(filesystem=filesystem, luks_format=luks_format)
                compile(program, f'<{filesystem}-device-fixture>', 'exec')
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program],
                                        input=json.dumps(request).encode(), capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(json.loads(result.stdout)['state'], 'refused')
        with self.assertRaisesRegex(ValueError, 'Unknown owned device fixture filesystem'):
            administrator_ufs_device_source(filesystem='fat32')
        with self.assertRaisesRegex(ValueError, 'Unknown owned device fixture filesystem'):
            administrator_ufs_device_source(filesystem='ufs1', luks_format='unknown')

    def test_ufs2_fixture_freezes_driver_digest_before_accepting_a_request(self):
        digest = 'a' * 64
        for luks_format in ('luks1', 'luks2', 'tcrypt'):
            with self.subTest(luks_format=luks_format):
                program = administrator_ufs_device_source(filesystem='ufs2', luks_format=luks_format,
                                                          ufs2_driver_sha256=digest)
                self.assertIn(f"ufs2_driver_sha256={digest!r}", program)
                self.assertIn('def linux_original_process_absence(', program)
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', program], input=b'{}',
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)['state'], 'refused')
        for filesystem, invalid_digest in [('ufs2', None), ('ufs2', 'a' * 63), ('ufs1', digest), ('btrfs', '')]:
            with self.subTest(filesystem=filesystem, digest=invalid_digest), self.assertRaises(ValueError):
                administrator_ufs_device_source(filesystem=filesystem, ufs2_driver_sha256=invalid_digest)

    def test_tcrypt_profile_requires_distinct_original_header_bytes_at_both_ends(self):
        with tempfile.NamedTemporaryFile() as image:
            image.truncate(UFS_DEVICE_BYTES)
            descriptor = image.fileno()
            claim = {'image': image.name, 'source': storage_source_record(os.fstat(descriptor))}
            primary, backup = b'a' * 512, b'b' * 512
            os.pwrite(descriptor, primary, 0)
            with self.assertRaisesRegex(ValueError, 'distinct populated VeraCrypt header regions'):
                ufs_device_profile(claim, luks_format='tcrypt')
            os.pwrite(descriptor, backup, UFS_DEVICE_BYTES - 128 * 1024)
            expected = {'format': 'tcrypt', 'payload_bytes': UFS_DEVICE_BYTES - 256 * 1024,
                        'header_sha256': [hashlib.sha256(header).hexdigest() for header in (primary, backup)]}
            self.assertEqual(ufs_device_profile(claim, luks_format='tcrypt'), expected)
            os.pwrite(descriptor, primary, UFS_DEVICE_BYTES - 128 * 1024)
            with self.assertRaisesRegex(ValueError, 'distinct populated VeraCrypt header regions'):
                ufs_device_profile(claim, luks_format='tcrypt')
