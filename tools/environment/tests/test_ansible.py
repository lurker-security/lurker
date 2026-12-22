from dataclasses import replace
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import load_site
from lurker_lab.environment import ansible
from lurker_lab.environment.cli import run_host


class AnsibleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.site = replace(load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example"),
                            path=self.root / "conf/site.toml")
        self.host = self.site.hosts["debian"]
        self.manifest = {"action": "apply", "operation": "setup", "tokens": {"debian": "a" * 32}, "upgrade": True}

        for name in ("conf/ansible.cfg", "ansible/packages.yml"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.touch()
        self.inventory = self.root / "conf/inventory.yml"

    def test_empty_or_ambiguous_target_does_not_launch_the_playbook(self):
        for hosts in ({}, {"first": {}, "second": {}}):
            self.inventory.write_text(json.dumps({"lurker": {"children": {"debian": {"hosts": hosts}}}}))
            with patch.object(ansible.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "one host"):
                ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
            run.assert_not_called()

    def test_selected_host_private_inventory_and_upgrade(self):
        self.inventory.write_bytes((Path(__file__).resolve().parents[2] / "conf/inventory.example.yml").read_bytes())
        with patch.object(ansible.subprocess, "run") as run:
            run.return_value.returncode = 0
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        args = run.call_args.args[0]
        self.assertEqual(args[:6], ["ansible-playbook", "-i", str(self.root / "conf/inventory.yml"),
                                    str(self.root / "ansible/packages.yml"), "--limit", "debian"])
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_CONFIG"], str(self.root / "conf/ansible.cfg"))
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_SSH_USETTY"], "false")
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        options = json.loads(args[-1])
        self.assertEqual(options["lurker_operation"], "setup")
        self.assertTrue(options["upgrade"])
        self.assertEqual(options["lurker_output_root"], "/srv/build/lurker/workspace")
        self.assertNotIn("a" * 32, str(args))

    def test_playbook_failure_stops_before_worker_transfer_and_releases_lock(self):
        lock = Mock()
        with (patch("lurker_lab.environment.cli.SSH"),
              patch("lurker_lab.environment.cli.HostLock", return_value=lock),
              patch.object(ansible, "install", side_effect=RuntimeError("package error")) as install,
              patch("lurker_lab.environment.cli.transfer_file") as transfer):
            result = run_host(self.site, self.host, SimpleNamespace(home="/home/tester"), {}, self.root, self.manifest)
        self.assertEqual(result["reason"], "package error")
        self.assertFalse(result["lock_retained"])
        lock.acquire.assert_called_once()
        lock.release.assert_called_once()
        install.assert_called_once()
        transfer.assert_not_called()
