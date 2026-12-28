import json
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
        self.site = replace(load_site(Path(__file__).resolve().parents[1] / "conf/site.toml.example"),
                            path=self.root / "conf/site.toml", output_root=self.root / "workspace")
        self.host = self.site.hosts["debian"]
        self.manifest = {"action": "apply", "operation": "setup", "tokens": {"debian": "a" * 32}, "upgrade": True}

        self.site.path.parent.mkdir()
        self.inventory = self.site.path.with_name("inventory.yml")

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
                self.assertTrue(target["ansible_python_interpreter"])

    def test_standalone_inventory_cannot_redirect_an_env_installation(self):
        self.inventory.write_text("unrelated: {hosts: {another: {}}}")
        with patch.object(ansible.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        self.assertEqual(run.call_args.kwargs["env"]["ANSIBLE_CONFIG"], str(self.root / "ansible.cfg"))
        self.assertEqual(json.loads((self.root / "target.yml").read_text()), ansible.inventory_for(self.host))
        self.assertEqual((self.root / "target.yml").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(str(self.inventory), run.call_args.args[0])

    def test_selected_host_private_inventory_and_upgrade(self):
        self.site.path.with_name("ansible.cfg").touch()
        with patch.object(ansible.subprocess, "run") as run:
            run.return_value.returncode = 0
            ansible.install(self.site, self.host, self.host.roots, self.manifest, self.root)
        args = run.call_args.args[0]
        self.assertEqual(args[:6], ["ansible-playbook", "-i", str(self.root / "target.yml"),
                                    str(Path(__file__).resolve().parents[1] / "src/ansible/packages.yml"),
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
        self.assertEqual(options["lurker_output_root"], "/srv/build/lurker/workspace")
        self.assertEqual(options["lurker_temp_root"], "/srv/build/lurker/workspace/tmp")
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

    def test_raw_bootstrap_prepares_private_directories_before_module_transfer(self):
        import os
        import shlex

        import yaml
        from jinja2 import Environment

        source = Path(__file__).resolve().parents[1] / "src/ansible"
        tasks = yaml.safe_load((source / "tasks/bootstrap.yml").read_text())
        raw = [item["ansible.builtin.raw"] for item in tasks if "ansible.builtin.raw" in item]
        template = Environment()
        template.filters.update(quote=shlex.quote, ternary=lambda check, a, b: a if check else b)
        workspace = self.root / "test area"
        values = dict(lab_workspace=str(workspace), login_home=str(self.root), ansible_check_mode=False,
                      lookup=lambda kind, name: (source / "files" / name).read_text(),
                      lab_tmp=str(workspace / "tmp"), lab_tools=str(workspace / "tools"),
                      lab_cache=str(workspace / "cache"), lab_results=str(workspace / "results"),
                      ansible_remote_tmp=str(workspace / "tmp/ansible"))
        def run(script):
            return subprocess.run(["/bin/sh", "-c", template.from_string(script).render(values)],
                                  env={"SUDO_UID": str(os.getuid()), "PATH": "/usr/bin:/bin"},
                                  capture_output=True, text=True, check=True)
        run(raw[1])
        run(raw[2])
        self.assertEqual((workspace / "tmp/ansible").stat().st_mode & 0o777, 0o700)
        self.assertFalse(run(raw[2]).stdout)
        (workspace / "tmp/ansible").rmdir()
        (workspace / "tmp/ansible").symlink_to(self.root)
        with self.assertRaises(subprocess.CalledProcessError):
            run(raw[2])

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
