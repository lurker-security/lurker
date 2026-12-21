from collections import Counter
import unittest

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import BACKENDS, LINUX
from lurker_lab.suites.planning.qualification_scope import (
    FILESYSTEMS, filesystem_scope, keyfile_regression_keys, metadata_scope_keys, preferences_scope_keys, reboot_scope_keys, refusal_scope_keys,
    storage_scope_keys,
)
from lurker_lab.suites.schema import case_key


# Full qualification also tracks pending DragonFly FUSE work. Package
# assertions still require exactly the release engines on the stable kernel.
QUALIFICATION_BACKENDS = {**BACKENDS, "dragonflybsd": ["luks1", "veracrypt", "gocryptfs", "cryfs", "cryptomator"]}


class QualificationStorageScopeTests(unittest.TestCase):
    def test_dragonfly_stable_package_excludes_pending_directory_engines(self):
        self.assertEqual(set(BACKENDS["dragonflybsd"]), {"luks1", "veracrypt"})

    def test_expands_both_storage_layers_and_all_reader_rows_on_each_profile(self):
        expected = {
            "archlinux": (78, 30, 0), "debian": (78, 30, 0), "fedora": (78, 30, 0),
            "gentoo": (78, 30, 0), "opensuse": (78, 30, 0), "ubuntu": (78, 30, 0),
            "freebsd": (36, 26, 1), "netbsd": (16, 6, 0), "openbsd": (24, 3, 3),
            "dragonflybsd": (21, 18, 0), "macos": (18, 18, 0),
        }
        self.assertEqual(set(expected), set(HOST_IDS))
        for host, counts in expected.items():
            with self.subTest(host=host):
                keys = storage_scope_keys(host)
                parts = [case_key(key) for key in keys]
                counts_by_id = Counter(key[1] for key in parts)
                self.assertEqual(tuple(counts_by_id[name] for name in ("V01", "V02", "V03")), counts)
                self.assertEqual(keys, tuple(sorted(set(keys))))
                self.assertEqual(len(filesystem_scope(host)), 10)
                for key in parts:
                    if key[5] in {"device", "device-backed-dir"}:
                        file_source = "file" if key[5] == "device" else "file-backed-dir"
                        self.assertTrue(any(entry[:5] == key[:5] and entry[5] == file_source for entry in parts), key)

    def test_reader_and_backing_scope_have_distinct_meanings(self):
        freebsd = dict(zip(FILESYSTEMS, filesystem_scope("freebsd"), strict=True))
        self.assertEqual(freebsd["apfs"], "reader-only | veracrypt file (mixed)")
        self.assertIn("writable", freebsd["ufs2"])
        self.assertNotIn("cryfs", freebsd["ufs2"])
        openbsd = dict(zip(FILESYSTEMS, filesystem_scope("openbsd"), strict=True))
        self.assertEqual(openbsd["btrfs"], "outside the profile")
        self.assertTrue(openbsd["xfs"].startswith("reader-only"))
        self.assertNotIn("fat32", FILESYSTEMS)
        fat32 = [case_key(key) for key in storage_scope_keys("dragonflybsd") if "/fat32/" in key]
        self.assertEqual([(key[2], key[5], key[-1]) for key in fat32], [("veracrypt", "file", "exchange")])

    def test_mac_usb_extension_adds_only_the_assigned_native_sample(self):
        usual = set(storage_scope_keys("macos"))
        extended = set(storage_scope_keys("macos", mac_usb_assigned=True))
        self.assertTrue(usual < extended)
        extra = [case_key(key) for key in extended - usual]
        self.assertEqual({(key[2], key[3], key[5]) for key in extra},
                         {("apfs", "apfs", "physical-sample"), ("veracrypt", "exfat", "physical-sample")})
        with self.assertRaisesRegex(ValueError, "requires the macOS profile"):
            storage_scope_keys("freebsd", mac_usb_assigned=True)

    def test_storage_refusals_cover_default_routes_and_both_linux_veracrypt_modes(self):
        for host in HOST_IDS:
            with self.subTest(host=host):
                keys = refusal_scope_keys(host)
                self.assertEqual(keys, tuple(sorted(set(keys))))
                family = "linux" if host in LINUX else host
                base_routes = {(p[2], p[3], p[4], p[5], p[6])
                               for p in map(case_key, storage_scope_keys(host))}
                parts = [case_key(key) for key in keys]
                for identifier in ("V04", "V05", "V06", "V07"):
                    cases = [p for p in parts if p[1] == identifier]
                    self.assertEqual({p[2] for p in cases}, set(QUALIFICATION_BACKENDS[family]))
                    self.assertEqual(len(cases), len(QUALIFICATION_BACKENDS[family]) + (family == "linux"))
                    self.assertTrue(all(tuple(p[2:7]) in base_routes for p in cases))
                    if family == "linux":
                        self.assertEqual({p[6] for p in cases if p[2] == "veracrypt"}, {"mixed", "login-user"})
                self.assertEqual(sum(p[1] == "V08" for p in parts), 1)
                self.assertEqual({p[-1] for p in parts}, {"default"})

    def test_metadata_selects_only_supported_cipher_and_credential_pairs(self):
        counts = {"linux": 27, "freebsd": 13, "netbsd": 2, "openbsd": 9, "dragonflybsd": 15, "macos": 11}
        for host in HOST_IDS:
            with self.subTest(host=host):
                family = "linux" if host in LINUX else host
                keys = metadata_scope_keys(host)
                self.assertEqual(keys, tuple(sorted(set(keys))))
                self.assertEqual(len(keys), counts[family])
                cases = [case_key(key) for key in keys]
                self.assertEqual({p[2] for p in cases}, set(QUALIFICATION_BACKENDS[family]))
                self.assertTrue(all(p[8] == "passphrase" for p in cases if p[2] in
                                    {"apple", "apfs", "cgd", "softraid", "raid1c", "cryfs"}))
                if family == "freebsd":
                    self.assertEqual({(p[8], p[9]) for p in cases if p[2] == "geli"},
                                     {("passphrase", "aes"), ("keyfile", "aes")})
                    self.assertEqual({(p[8], p[9]) for p in cases if p[2] == "pefs"},
                                     {("passphrase", "none"), ("keyfile", "none")})

    def test_reboot_uses_one_default_fixture_per_backend_and_excludes_mac(self):
        for host in HOST_IDS:
            with self.subTest(host=host):
                keys = reboot_scope_keys(host)
                self.assertEqual(keys, tuple(sorted(set(keys))))
                if host == "macos":
                    self.assertEqual(keys, ())
                    continue
                family = "linux" if host in LINUX else host
                cases = [case_key(key) for key in keys]
                self.assertEqual(Counter(p[2] for p in cases), dict.fromkeys(QUALIFICATION_BACKENDS[family], 1))
                self.assertTrue(all(p[5] in {"file", "file-backed-dir"} and p[8] == "passphrase" for p in cases))

    def test_preferences_require_each_directory_engine_on_its_default_backing(self):
        folder_engines = {"gocryptfs", "cryfs", "cryptomator"}
        profiles = {
            "linux": (folder_engines, "btrfs", "mixed"),
            "freebsd": (folder_engines | {"pefs"}, "ufs2", "mixed"),
            "netbsd": ({"cryfs"}, "ufs2", "mixed"),
            "openbsd": ({"cryfs"}, "ufs2", "mixed"),
            "dragonflybsd": (folder_engines, "hammer2", "mixed"),
            "macos": (folder_engines, "apfs", "login-user"),
        }
        for host in HOST_IDS:
            with self.subTest(host=host):
                engines, backing, privilege = profiles["linux" if host in LINUX else host]
                expected = {f"{host}/R02/{engine}/{backing}/backing/file-backed-dir/{privilege}/cli/passphrase/none/default"
                            for engine in engines}
                keys = preferences_scope_keys(host)
                self.assertEqual(keys, tuple(sorted(expected)))
                self.assertTrue(all(case_key(key)[1] == "R02" for key in keys))

    def test_binary_keyfile_regression_selects_disk_backends_and_the_mac_policy(self):
        expected = {'freebsd': {'geli', 'veracrypt'}, 'netbsd': set(), 'openbsd': {'veracrypt'},
                    'dragonflybsd': {'luks1', 'veracrypt'}, 'macos': {'veracrypt'}}
        for host in HOST_IDS:
            keys = [case_key(key) for key in keyfile_regression_keys(host)]
            backends = {'luks', 'luks1', 'veracrypt'} if host in LINUX else expected[host]
            self.assertEqual({row[2] for row in keys}, backends)
            for row in keys:
                self.assertEqual((row[1], row[4], row[5], row[7], row[8]), ('R08', 'inner', 'file', 'cli', 'keyfile'))
            if host == 'macos':
                self.assertEqual({row[-1] for row in keys}, {'happy-only', 'changed-keyfile'})
