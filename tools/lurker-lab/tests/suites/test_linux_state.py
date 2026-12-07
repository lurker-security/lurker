from pathlib import Path
import platform
import unittest

from lurker_lab.suites.linux_state import mount_inventory, storage_state


class NativeMountRecordsTests(unittest.TestCase):
    def test_escaped_native_paths_and_optional_fields_have_stable_identity(self):
        rows = mount_inventory("35 24 8:1 / /mnt/private\\040space rw,relatime shared:3 - ext4 /dev/sda1 rw,data=ordered\n")
        self.assertEqual(rows[0]["mountpoint"], "/mnt/private\\040space")
        self.assertEqual(rows[0]["optional"], ["shared:3"])
        self.assertEqual(rows[0]["device"], "8:1")
        self.assertEqual(rows[0]["options"], ["relatime", "rw"])

    def test_empty_duplicate_or_incomplete_native_records_are_rejected(self):
        row = "35 24 8:1 / / rw - ext4 /dev/sda1 rw\n"
        for data in ("", row + row, "35 24 8:1 / / rw ext4 /dev/sda1 rw", row.replace("8:1", "unknown")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                mount_inventory(data)

    @unittest.skipUnless(platform.system() == "Linux" and Path("/proc/self/mountinfo").is_file(), "native Linux inventory is required")
    def test_native_snapshot_reads_mounts_and_block_geometry_without_changes(self):
        result = storage_state()
        self.assertTrue(result["mounts"])
        self.assertTrue(result["devices"])
        self.assertTrue(result["mount_namespace"].startswith("mnt:["))
        self.assertTrue(all(type(row["sectors_512"]) is int and type(row["read_only"]) is bool for row in result["devices"]))
