import struct
import unittest

from lurker_lab.suites.native.dragonfly_fat32 import fat32_geometry


class DragonFlyFAT32Tests(unittest.TestCase):
    def test_dragonfly_fat32_boot_sector_reports_addressable_aligned_data(self):
        packet = bytearray(512)
        struct.pack_into("<HBHBHH", packet, 11, 512, 8, 32, 2, 0, 0)
        struct.pack_into("<II", packet, 32, 531968, 520)
        struct.pack_into("<I", packet, 44, 2)
        packet[-2:] = b"\x55\xaa"
        evidence = fat32_geometry(packet, 531968)
        self.assertEqual(evidence["cluster_bytes"], 4096)
        self.assertEqual(evidence["data_offset_bytes"], 548864)
        self.assertGreaterEqual(evidence["table_entries"], evidence["clusters"] + 2)
        with self.assertRaisesRegex(AssertionError, "volume serial"):
            fat32_geometry(packet, 531968, include_serial=True)
        packet[66] = 0x29
        struct.pack_into("<I", packet, 67, 0x125a4083)
        self.assertEqual(fat32_geometry(packet, 531968, include_serial=True),
                         evidence | {"volume_serial": "125a4083"})
        with self.assertRaisesRegex(AssertionError, "capacity"):
            fat32_geometry(packet, 531967)
        for offset, value, error in (
            (13, 4, "cluster size"), (14, 33, "data alignment"), (36, 24, "table cannot address"),
        ):
            bad = bytearray(packet)
            bad[offset] = value
            if offset == 36:
                bad[offset + 1] = 0
            with self.subTest(offset=offset), self.assertRaisesRegex(AssertionError, error):
                fat32_geometry(bad, 531968)
