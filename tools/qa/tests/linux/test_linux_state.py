from pathlib import Path
import platform
import tempfile
import unittest

from lurker_lab.suites.linux.linux_state import mount_inventory, storage_restored, storage_state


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


class LinuxStorageRestorationTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.sys = Path(temporary).resolve()
        self.loop = self.sys / "devices/virtual/block/loop0"
        self.loop.mkdir(parents=True)
        (self.loop / "holders").mkdir()
        (self.loop / "slaves").mkdir()
        for name, value in (("dev", "7:0"), ("size", "0"), ("ro", "0")):
            (self.loop / name).write_text(value + "\n")
        for relative in ("class/block/loop0", "dev/block/7:0"):
            alias = self.sys / relative
            alias.parent.mkdir(parents=True)
            alias.symlink_to(self.loop)
        disk = {"name": "vda", "device": "252:0", "native_path": "/sys/devices/virtio/block/vda",
                "sectors_512": 4096, "read_only": False, "partition": None}
        loop = {"name": "loop0", "device": "7:0", "native_path": str(self.loop),
                "sectors_512": 0, "read_only": False, "partition": None}
        self.before = {"valid": True, "schema": 1, "mount_namespace": "mnt:[1234]", "devices": [disk],
                       "mounts": [{"device": "252:0"}]}
        self.after = self.before | {"devices": [loop, disk]}

    def test_new_idle_loop_device_does_not_retain_an_already_retired_fixture(self):
        self.assertTrue(storage_restored(self.before, self.after, self.sys))

    def test_only_the_original_systemd_automount_can_activate_binfmt(self):
        target = "/proc/sys/fs/binfmt_misc"
        parent = dict(id=2, device="0:3", mountpoint=target, filesystem="autofs", source="systemd-1", root="/")
        child = dict(id=202, parent=2, device="0:53", mountpoint=target, filesystem="binfmt_misc",
                     source="binfmt_misc", root="/", options=["nodev", "noexec", "nosuid", "relatime", "rw"])
        before = self.before | dict(mounts=[parent])
        after = self.after | dict(mounts=[parent, child])
        self.assertTrue(storage_restored(before, after, self.sys))
        self.assertEqual(len(after["mounts"]), 2)
        for change in (dict(source="other"), dict(mountpoint="/other"), dict(filesystem="fuse"),
                       dict(parent=9), dict(device="7:0"), dict(root="/part"), dict(options=["rw"])):
            with self.subTest(**change):
                self.assertFalse(storage_restored(before, after | dict(mounts=[parent, child | change]), self.sys))
        for mounts in ([child], [parent, child, child], [parent | dict(id=3), child], [parent, child, {"device": "7:0"}]):
            self.assertFalse(storage_restored(before, after | dict(mounts=mounts), self.sys))
        self.assertFalse(storage_restored(before, after | dict(devices=[]), self.sys))
        self.assertFalse(storage_restored(before, after | dict(mount_namespace="changed"), self.sys))

    def test_backing_group_rejects_the_loop_even_when_the_capture_has_zero_sectors(self):
        (self.loop / "loop").mkdir()
        self.assertFalse(storage_restored(self.before, self.after, self.sys))

    def test_a_consumer_of_a_new_loop_device_prevents_restoration(self):
        (self.loop / "holders/dm-0").symlink_to(self.loop)
        self.assertFalse(storage_restored(self.before, self.after, self.sys))

    def test_disagreeing_kernel_device_alias_prevents_restoration(self):
        alias = self.sys / "dev/block/7:0"
        alias.unlink()
        alias.symlink_to(self.loop.parent)
        self.assertFalse(storage_restored(self.before, self.after, self.sys))

    def test_a_mount_change_or_existing_device_change_prevents_restoration(self):
        self.assertFalse(storage_restored(self.before, self.after | {"mounts": []}, self.sys))
        self.assertFalse(storage_restored(self.before, self.after | {"devices": self.after["devices"][:1]}, self.sys))
