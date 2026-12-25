"""Check both FAT32 routes without opening any live device."""

import struct
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_storage_identity import administrator_storage_source
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.planning.product_scope import verify_coverage
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_payload_profile import storage_payload_profile
from lurker_lab.suites.worker import required_capabilities


class LinuxFat32(unittest.TestCase):
    def test_every_linux_host_has_independent_privileged_and_login_user_routes(self):
        catalog, rows = assigned_catalog({host: {} for host in LINUX}, {"suites": ["cli"]})
        keys = {row["key"] for row in rows}
        verify_coverage(keys, LINUX)
        for host in LINUX:
            for method in ("luks", "luks1", "veracrypt"):
                prefix = f"{host}/V01/{method}/fat32/inner/file/"
                self.assertEqual({key.split("/")[6] for key in keys if key.startswith(prefix)},
                                 {"login-user", "mixed"})
        for row in rows:
            if "/V01/" not in row["key"] or "/fat32/inner/file/mixed/" not in row["key"]:
                continue
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(required_capabilities(recipe), {"kernel.module.dm_crypt", "kernel.module.vfat"})
            params = recipe["parameters"]
            self.assertEqual(params["profile"]["native_filesystem"], "vfat")
            argv = storage_cli_command(recipe["host"], "/bin/lurker", "create", "/test/vault", "/test/view",
                                       filesystem=params["filesystem_option"], create_profile=params.get("create_profile"))
            self.assertEqual(argv[argv.index("--filesystem") + 1], "fat32")
            with self.assertRaisesRegex(ValueError, "Privileged vault coverage"):
                verify_coverage(keys - {row["key"]}, LINUX)

    def test_frozen_observer_checks_fat_geometry_and_mapper_identity(self):
        packet = bytearray(512)
        packet[510:] = b"\x55\xaa"
        packet[82:90] = b"FAT32   "
        struct.pack_into("<HBHB", packet, 11, 512, 8, 32, 2)
        struct.pack_into("<IIHHI", packet, 32, 1048576, 1024, 0, 0, 2)
        struct.pack_into("<BI", packet, 66, 0x29, 0x1234abcd)
        for suffix, method in (("", "luks2"), ("luks1-", "luks1"), ("tcrypt-", "tcrypt")):
            route = storage_payload_profile("installed-linux-" + suffix + "fat32-v1")
            self.assertEqual(route["native_filesystem"], "fat32")
            self.assertEqual(route.get("luks_format", "luks2"), method)
            source = administrator_storage_source(native_filesystem="fat32", luks_format=method)
            observer = {}
            exec(source.split("\ntry:\n raw=")[0], observer)
            decode = observer["decode_fat32_boot_sector"]
            self.assertEqual(decode(packet, 512 << 20)["filesystem_id"], "1234abcd")
            with self.assertRaisesRegex(ValueError, "extent"):
                decode(packet, (512 << 20) - 1)
            mount = dict(filesystem="vfat", mount_root="/", readonly=False, filesystem_device="253:9")
            mapper = dict(path="/dev/dm-7", device="253:7", readonly=False)
            with patch("os.geteuid", return_value=0), patch("os.open") as opening:
                with self.assertRaisesRegex(ValueError, "writable mapper"):
                    observer["observe_mapper_superblock"](mount, mapper, "vfat", decode, offset=0, size=512)
            opening.assert_not_called()
