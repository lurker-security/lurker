"""Verify the NTFS boot sector and its exact writable mapper identity."""

import struct
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector, linux_ntfs_identity
from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source, linux_storage_route


class LinuxNtfsIdentityTests(unittest.TestCase):
    def test_serial_and_metadata_extent_describe_the_original_mapper(self):
        packet = bytearray(512)
        packet[3:11] = b'NTFS    '
        packet[510:512] = b'\x55\xaa'
        struct.pack_into('<HB', packet, 11, 512, 8)
        struct.pack_into('<QQQ', packet, 0x28, 8191, 4, 512)
        struct.pack_into('<Q', packet, 0x48, 0x123456789abcdef0)
        observed = decode_ntfs_boot_sector(bytes(packet), 4194304)
        self.assertEqual(observed, {'filesystem': 'ntfs', 'filesystem_id': '123456789abcdef0',
                                    'filesystem_bytes': 4193792, 'sector_bytes': 512, 'cluster_bytes': 4096,
                                    'mft_cluster': 4, 'mft_mirror_cluster': 512})
        with self.assertRaisesRegex(ValueError, 'extent'):
            decode_ntfs_boot_sector(bytes(packet), 4194304 - 1024)
        struct.pack_into('<Q', packet, 0x38, 1024)
        with self.assertRaisesRegex(ValueError, 'master file table'):
            decode_ntfs_boot_sector(bytes(packet), 4194304)

    def test_mount_of_a_different_device_refuses_before_a_native_read(self):
        mount = {'filesystem': 'ntfs3', 'mount_root': '/', 'readonly': False, 'filesystem_device': '253:8'}
        mapper = {'path': '/dev/dm-7', 'device': '253:7', 'readonly': False}
        with patch('os.geteuid', return_value=0), patch('os.open') as opening:
            with self.assertRaisesRegex(ValueError, 'writable mapper'):
                linux_ntfs_identity(mount, mapper)
        opening.assert_not_called()

    def test_ntfs_requires_its_own_native_filesystem_observer(self):
        request = {'filesystem': {'type': 'ntfs'}}
        owner = {'host_id': 'archlinux'}
        self.assertEqual(linux_storage_route(request, owner, native_filesystem='ntfs'), request['filesystem'])
        with self.assertRaises(ValueError):
            linux_storage_route(request, owner, native_filesystem='ext4')
        compile(administrator_storage_source(native_filesystem='ntfs', luks_format='tcrypt'), 'ntfs-tcrypt-observer', 'exec')
        compile(administrator_storage_source(native_filesystem='ntfs', luks_format='luks1'), 'ntfs-luks1-observer', 'exec')
        source = administrator_storage_source(native_filesystem='ntfs')
        compile(source, 'ntfs-mapper-observer', 'exec')
        self.assertIn('def linux_ntfs_identity(', source)
        self.assertNotIn('def linux_ntfs_identity(', administrator_storage_source())
