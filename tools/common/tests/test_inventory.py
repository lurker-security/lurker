"""Reject invalid inventories before any transport can be constructed."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS, default_site_path, load_site


EXAMPLE = Path(__file__).resolve().parents[2] / "common/tests/fixtures/local-site.toml"


class InventoryTests(unittest.TestCase):
    def test_gnupg_exclusion_is_optional_and_limited_to_one_action(self):
        self.assertIsNone(load_site(EXAMPLE).gnupg_add_recipients)
        example = EXAMPLE.read_text() + """
[gnupg.add_recipients]
case = "A02"
variant = "gnupg-add"
exclude = ["archlinux", "debian", "ubuntu", "fedora"]
reason = "Installed GnuPG lacks --add-recipients."
"""
        rule = self.parse(example).gnupg_add_recipients
        self.assertEqual(rule["exclude"], ["archlinux", "debian", "ubuntu", "fedora"])
        self.assertEqual(rule["reason"], "Installed GnuPG lacks --add-recipients.")
        for field, bad in (("case", "E03"), ("variant", "gnupg-recipients"), ("exclude", ["other"]),
                           ("exclude", ["ubuntu", "ubuntu"]), ("exclude", "archlinux"), ("reason", " ")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "gnupg.add_recipients"):
                self.parse(example.replace(f"{field} = {json.dumps(rule[field])}",
                                           f"{field} = {json.dumps(bad)}"))

    def test_openbsd_memory_map_policy_needs_explicit_authorization(self):
        self.assertIs(load_site(EXAMPLE).setup_openbsd_memory_maps, False)
        site = self.parse('setup_openbsd_memory_maps = true\n' + EXAMPLE.read_text())
        self.assertIs(site.setup_openbsd_memory_maps, True)
        for value in ('1', '"true"'):
            with self.assertRaisesRegex(ValueError, "setup_openbsd_memory_maps"):
                self.parse(f"setup_openbsd_memory_maps = {value}\n" + EXAMPLE.read_text())

    def test_setup_owner(self):
        self.assertEqual(load_site(EXAMPLE).setup_owner, "")
        site = self.parse('setup_owner = "tester"\n' + EXAMPLE.read_text())
        self.assertEqual(site.setup_owner, "tester")
        for bad in ('"tester:builders"', '"root:"', '"-R:wheel"', '"x:y/z"', 'true'):
            with self.assertRaisesRegex(ValueError, "setup_owner"):
                self.parse(f"setup_owner = {bad}\n" + EXAMPLE.read_text())

    def test_retention_limits(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "site.toml"
        for options, expected in (("", (5, 5)), ("keep_builds = 2\nkeep_test_rounds = 7\n", (2, 7))):
            path.write_text(options + EXAMPLE.read_text())
            site = load_site(path)
            self.assertEqual((site.keep_builds, site.keep_test_rounds), expected)
        for invalid in ("keep_builds = 0", "keep_test_rounds = true"):
            path.write_text(invalid + "\n" + EXAMPLE.read_text())
            with self.assertRaisesRegex(ValueError, "positive integer"):
                load_site(path)

    def test_site_default_follows_the_tool_checkout(self):
        tools = Path(__file__).resolve().parents[2]
        self.assertEqual(default_site_path(), tools / "conf/site.toml")

    def test_installed_commands_use_the_working_directory(self):
        with patch("lurker_lab.common.inventory.__file__", "/opt/venv/lurker_lab/common/inventory.py"):
            self.assertEqual(default_site_path(), Path("tools/conf/site.toml"))

    def parse(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site.toml"
            path.write_text(text)
            return load_site(path)

    def test_complete_site_and_overrides(self):
        text = EXAMPLE.read_text().replace("qa-", "another-")
        site = self.parse(text)
        self.assertEqual(tuple(site.hosts), HOST_IDS)
        self.assertEqual(site.hosts["debian"].ssh, "another-debian")
        self.assertEqual(site.hosts["macos"].tools["cargo"], "/opt/homebrew/opt/rustup/bin/cargo")
        self.assertEqual(site.hosts["debian"].resolved_roots("/home/other")["source_root"], "/home/other/lurker-lab/source")
        self.assertEqual(len(site.selected()), 11)

    def test_hardware_stress_tests_require_per_host_boolean_opt_in(self):
        text = EXAMPLE.read_text()
        self.assertFalse(any(host.allow_hardware_stress_tests for host in self.parse(text).selected()))
        for name in HOST_IDS:
            header = f"[hosts.{name}]"
            site = self.parse(text.replace(header, header + "\nallow_hardware_stress_tests = true"))
            self.assertEqual([host.id for host in site.selected() if host.allow_hardware_stress_tests], [name])
        for bad in ('"true"', '1', '[]'):
            with self.assertRaisesRegex(ValueError, "hosts.macos.allow_hardware_stress_tests"):
                self.parse(text.replace('[hosts.macos]', '[hosts.macos]\nallow_hardware_stress_tests = ' + bad))
        with self.assertRaisesRegex(ValueError, "unknown defaults field"):
            self.parse(text.replace("[defaults]", "[defaults]\nallow_hardware_stress_tests = true"))

    def test_reboot_is_explicit_and_false_by_default(self):
        text = EXAMPLE.read_text()
        self.assertFalse(any(host.allow_reboot for host in self.parse(text).selected()))
        for value in ('allow_reboot = "true"', 'allow_reboot = 1', 'reboot_guest = true', 'allow_disruptive_tests = true'):
            with self.assertRaises(ValueError):
                self.parse(text.replace("[hosts.debian]", "[hosts.debian]\n" + value))

    def test_physical_media_need_explicit_consent_even_with_a_serial(self):
        text = EXAMPLE.read_text()
        for name in ("freebsd", "netbsd"):
            devices = f"""
[[hosts.{name}.devices]]
kind = "physical-sample"
transport = "ata"
serial = "physical"
bytes = 123456
partition_uuid = "60e634a2-9acd-4c08-99fa-dd84c0e50836"
[[hosts.{name}.devices]]
kind = "guest-disk"
transport = "ata"
serial = "guest"
bytes = 123456
"""
            header = f"[hosts.{name}]"
            for flag, expected in (("", ["guest"]), ("false", ["guest"]), ("true", ["physical", "guest"])):
                option = "\nallow_physical_device_tests = " + flag if flag else ""
                host = self.parse(text.replace(header, header + option) + devices).hosts[name]
                self.assertEqual([v["serial"] for v in host.test_devices], expected)
            with self.assertRaisesRegex(ValueError, "allow_physical_device_tests"):
                self.parse(text.replace(header, header + "\nallow_physical_device_tests = 1"))

    def test_invalid_inputs(self):
        text = EXAMPLE.read_text()
        changes = (
            ('[hosts.debian]\nssh = "qa-debian"', ''),
            ('qa-debian', 'qa-arch'),
            ('output_root = "~/lurker-lab"', 'cache_root = "~/lurker-lab/source/cache"'),
            ('build_jobs = 2', 'unknown = true\nbuild_jobs = 2'),
            ('qa-debian', '-oProxyCommand=oops'),
            ('build_jobs = 2', 'build_jobs = true'),
            ('parallel_hosts = 2', 'parallel_hosts = 12'),
            ('[hosts.macos]\nssh = "qa-mac"', '[hosts.macos]\nssh = "qa-mac"\nallow_reboot = true'),
            ('~/lurker-lab', '~/lurker-lab/../cache'),
            ('/opt/homebrew/bin/uv', 'uv'),
            ('[hosts.debian]\nssh = "qa-debian"', '[hosts.debian]\nssh = "qa-debian"\ntools = "python"'),
        )
        for old, new in changes:
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.parse(text.replace(old, new))

    def test_openssl_override_uses_an_absolute_host_path(self):
        path = "/opt/cms/bin/openssl"
        text = EXAMPLE.read_text().replace(
            "[hosts.dragonflybsd]\n", f'[hosts.dragonflybsd]\ntools.openssl = "{path}"\n'
        )
        site = self.parse(text)
        self.assertEqual(site.hosts["dragonflybsd"].tools["openssl"], path)
        self.assertNotIn("openssl", site.hosts["debian"].tools)
        with self.assertRaisesRegex(ValueError, "tools.openssl must be an absolute"):
            self.parse(text.replace(path, "openssl"))

    def test_overlap_after_home_expansion(self):
        site = self.parse(EXAMPLE.read_text())
        site.hosts["debian"].roots["cache_root"] = "/home/other/lurker-lab/source/sub"
        with self.assertRaisesRegex(ValueError, "overlaps"):
            site.hosts["debian"].resolved_roots("/home/other")

    def test_device_assignment_validation(self):
        device = '\n[[hosts.macos.devices]]\nkind="physical-sample"\nserial="USB-1"\nbytes=1024\ntransport="usb"\n'
        with self.assertRaisesRegex(ValueError, "partition_uuid"):
            self.parse(EXAMPLE.read_text() + device)
        site = self.parse(EXAMPLE.read_text() + device + 'partition_uuid="60e634a2-9acd-4c08-99fa-dd84c0e50836"\n')
        self.assertEqual(site.hosts["macos"].devices[0]["serial"], "USB-1")


if __name__ == "__main__":
    unittest.main()
