import struct
import unittest
from uuid import UUID

from lurker_lab.suites.linux.linux_apfs_identity import apfs_object_checksum, decode_apfs_superblock


class LinuxApfsIdentityTests(unittest.TestCase):
    def setUp(self):
        self.packet = bytearray(4096)
        self.identifier = UUID('1dad2a75-4f59-4452-9b48-a87da25ba732')
        struct.pack_into('<QQI', self.packet, 8, 1, 4, 0x80000001)
        struct.pack_into('<4sIQ', self.packet, 32, b'NXSB', 4096, 65536)
        self.packet[72:88] = self.identifier.bytes
        struct.pack_into('<Q', self.packet, 184, 1026)

    def signed(self):
        struct.pack_into('<Q', self.packet, 0, apfs_object_checksum(self.packet[8:]))
        return bytes(self.packet)

    def test_reads_the_original_container_identity_and_extent(self):
        record = decode_apfs_superblock(self.signed(), 268435456)
        self.assertEqual(record['filesystem_id'], str(self.identifier))
        self.assertEqual(record['filesystem_bytes'], 268435456)
        self.assertEqual(record['volume_object_id'], 1026)

    def test_corruption_wrong_extent_and_an_additional_volume_are_refused(self):
        packet = self.signed()
        with self.assertRaisesRegex(ValueError, 'checksum'):
            decode_apfs_superblock(packet[:-1] + b'\xff', 268435456)
        with self.assertRaisesRegex(ValueError, 'geometry'):
            decode_apfs_superblock(packet, 268435455)
        struct.pack_into('<Q', self.packet, 192, 1027)
        with self.assertRaisesRegex(ValueError, 'geometry'):
            decode_apfs_superblock(self.signed(), 268435456)
