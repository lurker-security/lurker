"""Verify the exFAT header and distinguish its bounded mapper extent."""

import struct
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector, linux_exfat_identity
from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source, linux_storage_route


class LinuxExfatIdentityTests(unittest.TestCase):
    def test_native_serial_and_extent_identify_the_original_exfat_volume(self):
        packet = bytearray(512)
        packet[:11] = b'\xeb\x76\x90EXFAT   '
        packet[510:] = b'\x55\xaa'
        struct.pack_into('<QQ6I', packet, 64, 0, 8192, 24, 16, 64, 1016, 2, 0x02468ace)
        struct.pack_into('<H', packet, 104, 0x100)
        packet[108:111] = bytes((9, 3, 1))
        observed = decode_exfat_boot_sector(bytes(packet), 4194304)
        self.assertEqual((observed['filesystem_id'], observed['cluster_bytes'], observed['filesystem_bytes']),
                         ('02468ace', 4096, 4194304))
        with self.assertRaisesRegex(ValueError, 'extent'):
            decode_exfat_boot_sector(bytes(packet), 4194303)
        struct.pack_into('<I', packet, 84, 1)
        with self.assertRaisesRegex(ValueError, 'allocation tables'):
            decode_exfat_boot_sector(bytes(packet), 4194304)

    def test_a_mount_on_another_mapper_refuses_before_opening_any_device(self):
        mount = {'filesystem': 'exfat', 'mount_root': '/', 'readonly': False, 'filesystem_device': '253:8'}
        mapper = {'path': '/dev/dm-7', 'device': '253:7', 'readonly': False}
        with patch('os.geteuid', return_value=0), patch('os.open') as opening:
            with self.assertRaisesRegex(ValueError, 'writable mapper'):
                linux_exfat_identity(mount, mapper)
        opening.assert_not_called()

    def test_administrator_observer_only_accepts_a_frozen_exfat_route(self):
        request = {'filesystem': {'type': 'exfat'}}
        owner = {'host_id': 'debian'}
        self.assertEqual(linux_storage_route(request, owner, native_filesystem='exfat'), request['filesystem'])
        with self.assertRaisesRegex(ValueError, 'frozen observer'):
            linux_storage_route(request, owner, native_filesystem='ntfs')
        for luks_format in ('luks1', 'luks2'):
            source = administrator_storage_source(native_filesystem='exfat', luks_format=luks_format)
            self.assertIn('def decode_exfat_boot_sector', source)
            compile(source, '<exfat observer>', 'exec')
