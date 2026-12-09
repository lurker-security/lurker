"""Verify XFS superblock identity and extent."""

import struct
import unittest
import uuid

from lurker_lab.suites.linux_xfs_identity import decode_xfs_superblock


class LinuxXfsIdentityTests(unittest.TestCase):
    def test_uuid_log_and_extent_are_read_from_the_original_superblock(self):
        identifier = uuid.UUID("6786fcad-4e24-433d-a8bb-0624b8fef09e")
        packet = bytearray(512)
        struct.pack_into(">4sIQ", packet, 0, b"XFSB", 4096, 131072)
        packet[32:48] = identifier.bytes
        struct.pack_into(">Q", packet, 48, 65536)
        struct.pack_into(">IHH", packet, 96, 16384, 0xb4a5, 512)
        extent = 512 * 1024**2
        result = decode_xfs_superblock(bytes(packet), extent)
        self.assertEqual((result["filesystem_id"], result["filesystem_bytes"], result["version"]),
                         (str(identifier), extent, 5))
        self.assertEqual((result["log_blocks"], result["internal_log"]), (16384, True))
        with self.assertRaisesRegex(ValueError, "extent"):
            decode_xfs_superblock(bytes(packet), extent - 1)
        packet[126] = 1
        with self.assertRaisesRegex(ValueError, "geometry"):
            decode_xfs_superblock(bytes(packet), extent)
