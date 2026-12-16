import contextlib
import os
import struct
from types import SimpleNamespace
import unittest
from unittest import mock

from lurker_lab.suites.openbsd import openbsd_crypto_devices as devices


def ffs2_block():
    data = bytearray(8192)
    struct.pack_into("<I", data, 1372, 0x19540119)
    struct.pack_into("<q", data, 1000, 65536)
    struct.pack_into("<II", data, 144, 0x6B1711E5, 0x2ED4E721)
    struct.pack_into("<ii", data, 48, 16384, 2048)
    struct.pack_into("<q", data, 1080, 32768)
    return data


class DeviceObservationTests(unittest.TestCase):
    def test_reads_ffs1_extent_from_the_legacy_fragment_count(self):
        data = ffs2_block()
        struct.pack_into("<I", data, 1372, 0x011954)
        struct.pack_into("<i", data, 36, 32752)
        struct.pack_into("<i", data, 56, 8)
        self.assertEqual(devices.ffs1_identity(data), {
            "filesystem": "ufs1", "id": "6b1711e5:2ed4e721", "superblock_offset": 8192,
            "block_bytes": 16384, "fragment_bytes": 2048, "filesystem_bytes": 67076096,
        })
        for offset, fmt, value in ((1372, "<I", 0x19540119), (144, "<Q", 0), (36, "<i", -1), (56, "<i", 4)):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "FFSv1 superblock"):
                changed = bytearray(data)
                struct.pack_into(fmt, changed, offset, value)
                devices.ffs1_identity(changed)

    def test_reads_stable_ffs2_identity_and_geometry(self):
        data = ffs2_block()
        identity = {"filesystem": "ufs2", "id": "6b1711e5:2ed4e721", "superblock_offset": 65536,
                    "block_bytes": 16384, "fragment_bytes": 2048, "filesystem_bytes": 67108864}
        self.assertEqual(devices.ffs2_identity(data), identity)
        struct.pack_into("<q", data, 1072, 987654321)
        self.assertEqual(devices.ffs2_identity(data), identity)

    def test_raw_ffs1_requires_the_same_partition_and_reads_its_primary_superblock(self):
        node = SimpleNamespace(st_rdev=os.makedev(5, 16))
        with (mock.patch.object(devices, "raw_node", return_value=contextlib.nullcontext((7, node))) as raw,
              mock.patch.object(devices.os, "pread", return_value=b"native") as read,
              mock.patch.object(devices, "ffs1_identity", return_value={"filesystem": "ufs1"})):
            with self.assertRaisesRegex(ValueError, "different partitions"):
                devices.raw_ffs1_identity("sd2", os.makedev(4, 17))
            read.assert_not_called()
            self.assertEqual(devices.raw_ffs1_identity("sd2", os.makedev(4, 16)), {"filesystem": "ufs1"})
            read.assert_called_once_with(7, 8192, 8192)
            self.assertEqual(raw.call_args.args, ("rsd2a",))
    def test_rejects_ffs1_missing_id_and_invalid_geometry(self):
        for offset, fmt, value in ((1372, "<I", 0x011954), (1000, "<q", 8192), (144, "<Q", 0),
                                   (52, "<i", 1023), (1080, "<q", -1)):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "FFSv2 superblock"):
                data = ffs2_block()
                struct.pack_into(fmt, data, offset, value)
                devices.ffs2_identity(data)
        with self.assertRaisesRegex(ValueError, "length"):
            devices.ffs2_identity(ffs2_block()[:-1])

    def test_vnode_queries_one_exact_unit_with_verified_kernel_request(self):
        def ioctl(fd, code, data):
            self.assertEqual((fd, code, len(data)), (3, 0xC4104603, 1040))
            self.assertEqual(struct.unpack_from("@i", data, 1024), (-1,))
            struct.pack_into("@iIQ", data, 1024, 2, 15, 1312)

        with mock.patch.object(devices, "raw_node", return_value=contextlib.nullcontext((3, None))) as raw, \
             mock.patch.object(devices.fcntl, "ioctl", side_effect=ioctl):
            self.assertEqual(devices.vnode_backing_identity("vnd2"), {
                "unit": "vnd2", "source_device": 15, "source_inode": 1312, "authority": "VNDIOCGET",
            })
            raw.assert_called_once_with("rvnd2c")

    def test_vnode_rejects_a_different_or_unconfigured_unit(self):
        for returned_unit, inode in ((3, 1312), (2, 0)):
            def ioctl(_fd, _code, data):
                struct.pack_into("@iIQ", data, 1024, returned_unit, 15, inode)

            with self.subTest(unit=returned_unit, inode=inode), \
                 mock.patch.object(devices, "raw_node", return_value=contextlib.nullcontext((3, None))), \
                 mock.patch.object(devices.fcntl, "ioctl", side_effect=ioctl), \
                 self.assertRaisesRegex(ValueError, "different unit or no attached backing file"):
                devices.vnode_backing_identity("vnd2")


if __name__ == "__main__":
    unittest.main()
