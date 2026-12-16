"""Verify the ext4 superblock identity against the mapper extent."""

import struct
import unittest
import uuid
from unittest.mock import patch

from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock, linux_ext4_identity
from lurker_lab.suites.linux.linux_storage_fixture import administrator_storage_fixture_source
from lurker_lab.suites.linux.linux_storage_identity import linux_storage_route


class LinuxExt4IdentityTests(unittest.TestCase):
    def test_superblock_records_the_uuid_extent_and_journal_bit(self):
        packet = bytearray(1024)
        expected = uuid.UUID("cfcc2f0c-b57a-4ea9-8cd3-4186c691f861")
        packet[0x38:0x3a] = b"\x53\xef"
        packet[0x68:0x78] = expected.bytes
        struct.pack_into("<I", packet, 0x04, 1024)
        struct.pack_into("<I", packet, 0x18, 2)
        struct.pack_into("<II", packet, 0x5c, 4, 0x80)
        result = decode_ext4_superblock(bytes(packet), 4 * 1024**2)
        self.assertEqual(result, {"filesystem": "ext4", "filesystem_id": str(expected), "block_bytes": 4096,
                                  "filesystem_bytes": 4 * 1024**2, "has_journal": True, "superblock_offset": 1024})
        with self.assertRaisesRegex(ValueError, "extent"):
            decode_ext4_superblock(bytes(packet), 4 * 1024**2 - 1)
        struct.pack_into("<I", packet, 0x150, 1)
        with self.assertRaisesRegex(ValueError, "extent"):
            decode_ext4_superblock(bytes(packet), 4 * 1024**2)

    def test_wrong_mounted_mapper_refuses_before_opening_a_device(self):
        mount = {"filesystem": "ext4", "mount_root": "/", "readonly": False, "filesystem_device": "253:8"}
        mapper = {"path": "/dev/dm-7", "device": "253:7", "readonly": False}
        with patch("os.geteuid", return_value=0), patch("os.open") as opening:
            with self.assertRaisesRegex(ValueError, "writable mapper"):
                linux_ext4_identity(mount, mapper)
        opening.assert_not_called()

    def test_ext4_is_admitted_only_by_its_assigned_observer(self):
        request = {"filesystem": {"type": "ext4"}}
        owner = {"host_id": "debian"}
        self.assertEqual(linux_storage_route(request, owner, native_filesystem="ext4"), request["filesystem"])
        with self.assertRaises(ValueError):
            linux_storage_route(request, owner, allow_ufs=True)
        with self.assertRaises(ValueError):
            linux_storage_route(request, {"host_id": "freebsd"}, native_filesystem="ext4")
        self.assertNotIn("def linux_ext4_identity(", administrator_storage_fixture_source())
        source = administrator_storage_fixture_source(native_filesystem="ext4")
        compile(source, "ext4-fixture", "exec")
        self.assertIn("def linux_ext4_identity(", source)
