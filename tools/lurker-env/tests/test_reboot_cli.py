import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from lurker_env.common.inventory import load_site
from lurker_env.environment.cli import main


class RebootCLITests(unittest.TestCase):
    def test_unassigned_or_mac_reboot_is_rejected_before_ssh(self):
        config = Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"
        site = load_site(config)
        site = replace(site, hosts=site.hosts | {"archlinux": replace(site.hosts["archlinux"], allow_reboot=False)})
        for host in ("macos", "archlinux"):
            with self.subTest(host=host), patch("lurker_env.environment.cli.load_site", return_value=site), \
                 patch("lurker_env.environment.cli.inspect_hosts") as inspect:
                self.assertEqual(main(["reboot", "--config", str(config), "--host", host, "--expected-release", "7.3.7"]), 64)
                inspect.assert_not_called()

    def test_reboot_dispatch_returns_its_native_verdict(self):
        config = Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"
        site = load_site(config)
        hosts = site.hosts | {"archlinux": replace(site.hosts["archlinux"], allow_reboot=True)}
        site = replace(site, hosts=hosts)
        with patch("lurker_env.environment.cli.load_site", return_value=site), \
             patch("lurker_env.environment.cli.inspect_hosts", return_value=({"archlinux": "identity"}, {})), \
             patch("lurker_env.environment.guest_reboot.run", return_value={"status": "ready"}) as reboot:
            self.assertEqual(main(["reboot", "--config", str(config), "--host", "archlinux", "--expected-release", "7.3.7"]), 0)
            reboot.assert_called_once_with(site, hosts["archlinux"], "identity", expected_release="7.3.7", resume=None)


if __name__ == "__main__":
    unittest.main()
