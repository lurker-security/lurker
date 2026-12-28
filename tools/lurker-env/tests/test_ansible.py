import json
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lurker_env.common.inventory import load_site
from lurker_env.environment import ansible
from lurker_env.environment.cli import run_host


class AnsibleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.site = replace(load_site(Path(__file__).resolve().parents[1] / "tests/fixtures/local-site.toml"),
                            path=self.root / "conf/site.toml", output_root=self.root / "workspace")
        self.host = self.site.hosts["debian"]
        self.manifest = {"action": "apply", "operation": "setup", "tokens": {"debian": "a" * 32}, "upgrade": True}

        self.site.path.parent.mkdir()

    def test_generated_inventory_uses_only_the_selected_machine_and_platform(self):
        from lurker_env.common.inventory import HOST_IDS

        for platform in HOST_IDS:
            with self.subTest(platform=platform):
                host = replace(self.site.hosts[platform], id="second", user="tester", port=2222)
                inventory = ansible.inventory_for(host)["lurker"]["children"]
                self.assertEqual(list(inventory), [platform])
                self.assertEqual(list(inventory[platform]["hosts"]), ["env_target"])
                target = inventory[platform]["hosts"]["env_target"]
                self.assertEqual(target["ansible_host"], host.ssh)
                self.assertEqual(target["ansible_user"], "tester")
                self.assertEqual(target["ansible_port"], 2222)
                expected = {"freebsd": "/usr/local/bin/python3.15", "netbsd": "/usr/pkg/bin/python3.14",
                            "openbsd": "/usr/local/bin/python3.14", "dragonflybsd": "/usr/local/bin/python3.14",
                            "macos": "auto"}
                self.assertEqual(target["ansible_python_interpreter"], expected.get(platform, "/usr/bin/python3"))

    def test_standalone_inventory_cannot_redirect_an_env_installation(self):
        modules = ansible.default_site_path().with_name("test-modules.toml")
        (self.root / "conf/test-modules.toml").write_bytes(modules.read_bytes())
        root = self.root / "ansible"
        inventory = root / "inventory/hosts.yml"
        inventory.parent.mkdir(parents=True)
        inventory.write_text("unrelated: {hosts: {another: {}}}")
        config = root / "ansible.cfg"
        config.write_text("[defaults]\ninventory = ./inventory/hosts.yml\n")
        for name in ("playbooks/group_vars/debian.yml", "playbooks/packages.yml"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ansible.ansible_root() / name).read_bytes())
        with (patch("lurker_env.common.inventory.PROJECT_ROOT", self.root),
              patch.object(ansible.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run):
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_CONFIG"], str(config))
        self.assertIn("@" + str(root / "playbooks/group_vars/debian.yml"), run.call_args.args[0])
        self.assertEqual(json.loads((self.root / "target.yml").read_text()), ansible.inventory_for(self.host))
        self.assertEqual((self.root / "target.yml").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(str(inventory), run.call_args.args[0])

    def test_external_site_without_config_stops_before_dispatch(self):
        with patch.object(ansible.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "ansible.cfg"):
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        run.assert_not_called()
        self.assertFalse((self.root / "target.yml").exists())

    @unittest.skipUnless(shutil.which("ansible-playbook"), "Ansible extra is unavailable")
    def test_site_package_list_replaces_all_playbook_package_groups(self):
        self.site.path.with_name("ansible.cfg").touch()
        custom = self.site.path.parent / "group_vars/debian.yml"
        custom.parent.mkdir()
        custom.write_text("package_manager: apt\nos_packages: {argo: [], additional: [fixture-package]}\n")
        run = subprocess.run

        def list_packages(command, **kwargs):
            return run([*command, "--tags", "list"], timeout=45, **kwargs)

        with patch.object(ansible.subprocess, "run", side_effect=list_packages):
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        log = (self.root / "ansible.log").read_text()
        self.assertIn("fixture-package", log)
        self.assertNotIn('"upstream_downloads"', log)
        self.assertNotIn('"optional_packages"', log)

    def test_selected_host_private_inventory_and_upgrade(self):
        self.site.path.with_name("ansible.cfg").touch()
        with patch.object(ansible.subprocess, "run") as run:
            run.return_value.returncode = 0
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        args = run.call_args.args[0]
        self.assertEqual(args[:6], ["ansible-playbook", "-i", str(self.root / "target.yml"),
                                    str(Path(__file__).resolve().parents[1] / "ansible/playbooks/packages.yml"),
                                    "--limit", "env_target"])
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_CONFIG"], str(self.root / "conf/ansible.cfg"))
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_SSH_USETTY"], "false")
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        scratch = self.root / "workspace/tmp"
        self.assertEqual(scratch.stat().st_mode & 0o777, 0o700)
        for name in ("TMPDIR", "ANSIBLE_HOME", "ANSIBLE_LOCAL_TEMP", "ANSIBLE_SSH_CONTROL_PATH_DIR"):
            self.assertTrue(Path(run.call_args.kwargs["env"][name]).is_relative_to(scratch))
        options = json.loads(args[-1])
        self.assertEqual(options["lurker_operation"], "setup")
        self.assertIs(options["lurker_desktop_tests"], False)
        self.assertTrue(options["upgrade"])
        self.assertEqual(options["lurker_output_root"], "~/lurker-lab")
        self.assertEqual(options["lurker_temp_root"], "~/lurker-lab/tmp")
        self.assertNotIn("a" * 32, str(args))

    def test_package_failure_reports_the_task_and_actual_error(self):
        self.site.path.with_name("ansible.cfg").touch()

        def failed(*args, **kwargs):
            kwargs["stdout"].write('TASK [Install native packages]\nfatal: [debian-01]: FAILED! => {"msg":"Package example-package was not found"}\n')
            return SimpleNamespace(returncode=2)

        with patch.object(ansible.subprocess, "run", side_effect=failed), self.assertRaisesRegex(
                RuntimeError, "Package example-package was not found") as error:
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        self.assertIn("Install native packages", str(error.exception))
        self.assertIn("ansible.log", str(error.exception))

    def test_playbook_failure_stops_before_worker_transfer_and_releases_lock(self):
        lock = Mock()
        with (patch("lurker_env.environment.cli.SSH"),
              patch("lurker_env.environment.cli.HostLock", return_value=lock),
              patch.object(ansible, "install", side_effect=RuntimeError("package error")) as install,
              patch("lurker_env.environment.cli.transfer_file") as transfer):
            result = run_host(self.site, self.host, SimpleNamespace(home="/home/tester"), {}, self.root, self.manifest)
        self.assertEqual(result["reason"], "package error")
        self.assertFalse(result["lock_retained"])
        lock.acquire.assert_called_once()
        lock.release.assert_called_once()
        install.assert_called_once()
        transfer.assert_not_called()

    def test_packages_only_command_checks_identity_holds_lock_and_never_dispatches_a_worker(self):
        from lurker_env.environment.cli import main

        site = replace(self.site, hosts={"debian": self.host})
        identity = SimpleNamespace(home="/home/tester", host_id="debian", system="Linux",
                                   distribution_release="13")
        lock = Mock()
        with (patch("lurker_env.environment.cli.SSH"),
              patch("lurker_env.environment.cli.load_site", return_value=site),
              patch("lurker_env.environment.cli.inspect_hosts", return_value=({"debian": identity}, {})),
              patch("lurker_env.environment.cli.tools_identity", return_value={"commit": "a" * 40, "files": {}}),
              patch("lurker_env.environment.cli.HostLock", return_value=lock),
              patch("lurker_env.environment.cli.package_tools") as package,
              patch.object(ansible, "install", side_effect=lambda *args: lock.acquire.assert_called_once()) as install,
              patch("lurker_env.environment.cli.bundle_source") as bundle,
              patch("lurker_env.environment.cli.transfer_file") as transfer):
            self.assertEqual(main(["ansible", "--host", "debian", "--upgrade"]), 0)
        self.assertTrue(install.call_args.args[3]["upgrade"])
        lock.release.assert_called_once()
        package.assert_not_called()
        bundle.assert_not_called()
        transfer.assert_not_called()
