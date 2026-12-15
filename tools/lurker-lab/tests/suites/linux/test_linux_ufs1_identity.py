import struct
import unittest

from lurker_lab.suites.linux.linux_ufs1_identity import check_ufs1_mount, decode_ufs1_superblock


def superblock(order):
    record = bytearray(1376)
    struct.pack_into(order + "III", record, 48, 16384, 2048, 8)
    struct.pack_into(order + "II", record, 144, 0x66010203, 0xA1B2C3D4)
    struct.pack_into(order + "I", record, 1372, 0x11954)
    return record


class LinuxUfs1IdentityTests(unittest.TestCase):
    def test_reads_the_stable_ufs1_identity_in_each_byte_order(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                self.assertEqual(decode_ufs1_superblock(bytes(superblock(order))), {
                    "filesystem": "ufs1", "filesystem_id": ["66010203", "a1b2c3d4"],
                    "block_bytes": 16384, "fragment_bytes": 2048, "superblock_offset": 8192,
                })

    def test_rejects_ufs2_and_inconsistent_fragment_geometry(self):
        wrong_magic = superblock("<")
        struct.pack_into("<I", wrong_magic, 1372, 0x19540119)
        with self.assertRaisesRegex(ValueError, "UFS1 magic"):
            decode_ufs1_superblock(bytes(wrong_magic))
        inconsistent = superblock("<")
        struct.pack_into("<I", inconsistent, 56, 4)
        with self.assertRaisesRegex(ValueError, "geometry"):
            decode_ufs1_superblock(bytes(inconsistent))
        with self.assertRaisesRegex(ValueError, "truncated"):
            decode_ufs1_superblock(bytes(inconsistent[:-1]))

    def test_requires_the_original_writable_native_44bsd_mount(self):
        mount = {"filesystem": "ufs", "readonly": False, "mount_root": "/",
                 "filesystem_device": "252:4", "mount_id": "99"}
        row = {"id": 99, "filesystem": "ufs", "device": "252:4", "root": "/",
               "options": ["rw"], "super_options": ["rw", "ufstype=44bsd"]}
        mapper = {"device": "252:4", "readonly": False}
        check_ufs1_mount(mount, row, mapper)
        for change in ({"device": "252:5"}, {"id": 98}, {"root": "/foreign"}, {"options": ["ro"]},
                       {"super_options": ["ro", "ufstype=44bsd"]}, {"super_options": ["rw", "ufstype=ufs2"]},
                       {"super_options": ["rw", "ufstype=44bsd", "ufstype=ufs2"]}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "does not match"):
                check_ufs1_mount(mount, row | change, mapper)
