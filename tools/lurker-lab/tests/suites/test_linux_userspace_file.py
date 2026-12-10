import struct
import unittest
import uuid

from lurker_lab.suites.linux_userspace_file import OPERATION, RAW_BYTES, decode_raw_btrfs, linux_userspace_file_recipe
from lurker_lab.suites.qualification_scope import storage_scope_keys
from lurker_lab.suites.worker import required_capabilities


class UserspaceFileTests(unittest.TestCase):
    def test_raw_btrfs_requires_the_primary_single_device_superblock_within_the_image(self):
        packet = bytearray(4096)
        fsid = uuid.UUID('901c9cc5-ada2-4bbe-bf10-2ab88721c7e1')
        packet[0x20:0x30] = fsid.bytes
        struct.pack_into('<Q', packet, 0x30, 65536)
        packet[0x40:0x48] = b'_BHRfS_M'
        struct.pack_into('<QQQQII', packet, 0x70, RAW_BYTES, 1024**2, 6, 1, 4096, 16384)
        self.assertEqual(decode_raw_btrfs(bytes(packet), RAW_BYTES), {'filesystem': 'btrfs', 'uuid': str(fsid),
                         'volume_bytes': RAW_BYTES, 'devices': 1, 'sector_bytes': 4096, 'node_bytes': 16384})
        for offset, value in ((0x30, 0), (0x70, RAW_BYTES + 4096), (0x88, 2)):
            invalid = bytearray(packet)
            struct.pack_into('<Q', invalid, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode_raw_btrfs(bytes(invalid), RAW_BYTES)

    def test_v01_uses_the_scoped_login_user_route_and_all_three_payload_phases(self):
        for filesystem in ('btrfs', 'ext4', 'xfs', 'exfat', 'ntfs'):
            with self.subTest(filesystem=filesystem):
                recipe = linux_userspace_file_recipe('debian', filesystem)
                self.assertEqual(recipe['operation'], OPERATION)
                self.assertIn(recipe['key'], storage_scope_keys('debian'))
                self.assertEqual(required_capabilities(recipe), {'host.linux-filesystem', 'fuse.device-access', 'kernel.module.fuse'})
                assertions = [step['id'] for step in recipe['assertions']]
                self.assertIn('namespace-payload-move-file-between-parents', assertions)
                self.assertEqual([name for name in assertions if name.endswith('-filesystem-match')],
                                 ['write-filesystem-match', 'append-filesystem-match', 'verify-filesystem-match'])
                self.assertLess(assertions.index('unrelated-access-denied'), assertions.index('verify-close-exit'))
