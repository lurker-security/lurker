import gzip
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.linux_kernel import matching_release, module, probe, ufs_boot_configuration


class LinuxKernelTests(unittest.TestCase):
    def test_headers_supply_ufs_config_when_proc_config_is_missing(self):
        from types import SimpleNamespace
        identity = SimpleNamespace(system="Linux", release="7.3.9-test")
        with tempfile.TemporaryDirectory() as root, \
             patch("lurker_lab.common.linux_kernel.module", side_effect=lambda name, *_: {"id": name, "observed": {}}), \
             patch("lurker_lab.common.linux_kernel.ufs_boot_configuration",
                   side_effect=[{"available": False}, {"available": True}]) as config:
            rows = probe(identity, root, required={"kernel.module.ufs", "kernel.module.ntfs3"})
        self.assertEqual([row["id"] for row in rows], ["ufs", "ntfs3"])
        self.assertTrue(rows[0]["observed"]["boot_configuration"]["available"])
        config.assert_called_with(Path("/lib/modules/7.3.9-test/build/.config"))

    def test_ufs_boot_configuration_distinguishes_unset_from_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "config.gz"
            unavailable = ufs_boot_configuration(config)
            self.assertFalse(unavailable["available"])
            self.assertIsNone(unavailable["options"]["CONFIG_UFS_FS_WRITE"])

            config.write_bytes(gzip.compress(b"CONFIG_UFS_FS=m\n# CONFIG_UFS_FS_WRITE is not set\n"))
            observed = ufs_boot_configuration(config)
            self.assertTrue(observed["available"])
            self.assertEqual(observed["options"], {"CONFIG_UFS_FS": "m", "CONFIG_UFS_FS_WRITE": "n"})

            config.write_bytes(gzip.compress(b"CONFIG_UFS_FS=y\nCONFIG_UFS_FS_WRITE=y\n"))
            self.assertEqual(ufs_boot_configuration(config)["options"],
                             {"CONFIG_UFS_FS": "y", "CONFIG_UFS_FS_WRITE": "y"})
            plain = Path(temporary) / "config-7.3.0-test"
            plain.write_text("CONFIG_UFS_FS=m\n# CONFIG_UFS_FS_WRITE is not set\n")
            self.assertEqual(ufs_boot_configuration(plain)["options"],
                             {"CONFIG_UFS_FS": "m", "CONFIG_UFS_FS_WRITE": "n"})

    def test_vermagic_requires_the_complete_running_release(self):
        self.assertTrue(matching_release("6.12.118-cloud SMP modversions", "6.12.118-cloud"))
        self.assertFalse(matching_release("6.12.118-cloud-old SMP", "6.12.118-cloud"))
        self.assertFalse(matching_release("", "6.12.118-cloud"))

    def test_missing_or_unqueryable_native_module_is_blocked(self):
        record = module("hammer2", "6.12.118-cloud", None)
        self.assertEqual(record["status"], "blocked")
        with patch("lurker_lab.common.linux_kernel.trusted_path"), \
             patch("lurker_lab.common.linux_kernel.subprocess.run", side_effect=subprocess.CalledProcessError(1, ['modinfo'])):
            self.assertEqual(module("hammer2", "6.12.118-cloud", "/sbin/modinfo")["status"], "blocked")
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            module("arbitrary-module", "6.12.118-cloud", None)

    def test_matching_vermagic_cannot_admit_a_module_outside_its_native_cohort(self):
        with tempfile.TemporaryDirectory() as temporary:
            outside = Path(temporary) / "ufs.ko"
            outside.write_bytes(b"foreign module")
            values = {"filename": str(outside), "vermagic": "6.12.118-cloud SMP", "srcversion": ""}
            def query(argv, **kwargs):
                return subprocess.CompletedProcess(argv, 0, values[argv[-2]] + "\n", "")
            original = Path.resolve
            def resolve(path, **kwargs):
                if str(path) == "/lib/modules/6.12.118-cloud":
                    return Path("/verified-cohort")
                return original(path, **kwargs)
            with patch("lurker_lab.common.linux_kernel.trusted_path"), \
                 patch("lurker_lab.common.linux_kernel.subprocess.run", side_effect=query), \
                 patch.object(Path, "resolve", resolve):
                record = module("ufs", "6.12.118-cloud", "/sbin/modinfo")
            self.assertEqual(record["status"], "blocked")
            self.assertEqual(record["observed"]["vermagic"], "6.12.118-cloud SMP")

    def test_distribution_driver_needs_only_native_availability(self):
        with patch("lurker_lab.common.linux_kernel.trusted_path"), \
             patch("lurker_lab.common.linux_kernel.subprocess.run") as query:
            query.return_value = subprocess.CompletedProcess([], 0, __file__, "")
            row = module("ext4", "running", "/sbin/modinfo")
            self.assertEqual(row["status"], "ready")
            self.assertEqual(query.call_count, 1)
            self.assertEqual(query.call_args.args[0], ["/sbin/modinfo", "-k", "running", "-F", "filename", "ext4"])

    def test_builtin_inventory_is_checked_for_experimental_drivers(self):
        for name, entries, expected in (("fuse", "kernel/fs/fuse/fuse.ko\n", "ready"),
                                        ("dm_crypt", "kernel/drivers/md/dm-crypt.ko\n", "ready"),
                                        ("btrfs", "kernel/fs/btrfs/btrfs.ko\n", "ready"),
                                        ("ufs", "kernel/fs/fuse/fuse.ko\n", "blocked")):
            with self.subTest(name=name):
                def query(argv, **kwargs):
                    value = "(builtin)" if argv[-2] == "filename" else ""
                    return subprocess.CompletedProcess(argv, 0, value, "")
                with patch("lurker_lab.common.linux_kernel.trusted_path"), \
                     patch("lurker_lab.common.linux_kernel.subprocess.run", side_effect=query), \
                     patch.object(Path, "read_text", return_value=entries), \
                     patch.object(Path, "exists", return_value=False), \
                     patch("lurker_lab.common.linux_kernel.sha256_file", return_value="a" * 64):
                    record = module(name, "6.12.118-cloud", "/sbin/modinfo")
                self.assertEqual(record["status"], expected)


if __name__ == "__main__":
    unittest.main()
