from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.dependencies import inputs
from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import atomic_json
from lurker_lab.common.source import package_tools
from lurker_lab.environment.bootstrap_recovery import READ_WORKERS, observe_failure
from lurker_lab.environment.profiles import load_profile


class BaseShellOnly:
    def __init__(self, processes="9 9 S sshd\n", tools=b"python\t\ngit\t/usr/bin/git\n"):
        self.processes = processes
        self.tools = tools
        self.commands = []

    def shell(self, script, arguments):
        output = b"17\tMon Dec  7 00:00:00 2026\n" if script == READ_WORKERS else self.tools
        return subprocess.CompletedProcess([], 0, output, b"")

    def run(self, arguments):
        self.commands.append(arguments)
        return subprocess.CompletedProcess([], 0, self.processes.encode(), b"")


class BootstrapRecoveryTests(unittest.TestCase):
    def fixture(self, root, target="debian"):
        host = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example").hosts[target]
        profile = load_profile(host.id)
        identity = SimpleNamespace(home="/home/tester", uid=1001, machine="machine", boot="boot", sudo="/usr/bin/sudo")
        operation = "20261207T003914Z-46870c06"
        local = root / "hosts" / host.id
        local.mkdir(parents=True)
        artifact = package_tools(root / "tools.zip")
        manifest = {"tools": artifact, "tokens": {host.id: "a" * 32}, "operation": operation}
        job = str(Path(host.resolved_roots(identity.home)["work_root"]) / "bootstrap" / operation)
        atomic_json(local / "result.json", {"status": "failed", "lock_retained": True})
        atomic_json(local / "bootstrap.json", {"status": "started", "inputs": {"owner": identity.uid, "machine": identity.machine,
                    "boot": identity.boot, "root": job, "manager": profile["manager"], "packages": profile["bootstrap"]}})
        return host, identity, manifest, job

    def test_failed_terminal_installer_can_be_reconciled_with_only_base_shell_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, job = self.fixture(root)
            transport = BaseShellOnly()
            with patch("lurker_lab.environment.bootstrap_recovery.observe", return_value={"status": "terminal", "exit": 100, "root": job}):
                proof = observe_failure(transport, host, identity, manifest, root)
            self.assertTrue(proof["eligible"])
            self.assertEqual(transport.commands, [["/bin/ps", "-ax", "-o", "pid=", "-o", "pgid=", "-o", "state=", "-o", "comm="]])

    def test_homebrew_recovery_checks_the_archive_selection_even_after_a_tool_upgrade(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, _ = self.fixture(root, "macos")
            local = root / "hosts" / host.id
            installer = inputs("setup")["homebrew"]
            owner = {"machine": identity.machine, "boot": identity.boot, "uid": identity.uid}
            atomic_json(local / "homebrew-bootstrap.json", {"owner": owner, "installer": installer})
            (local / "bootstrap-downloads").mkdir()
            (local / "bootstrap-downloads" / installer["sha256"]).write_bytes(b"changed")
            with patch("lurker_lab.environment.homebrew_bootstrap.INSTALLER", {}), \
                    self.assertRaisesRegex(ValueError, "restore the frozen Homebrew installer"):
                observe_failure(BaseShellOnly(), host, identity, manifest, root)

    def test_uncertain_or_successful_initial_steps_require_resume_instead_of_lock_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, job = self.fixture(root)
            for status, exit_code in (("absent", None), ("running", None), ("uncertain", None), ("stopped", None), ("terminal", 0)):
                with self.subTest(status=status), patch("lurker_lab.environment.bootstrap_recovery.observe", return_value={"status": status, "exit": exit_code, "root": job}):
                    transport = BaseShellOnly()
                    self.assertFalse(observe_failure(transport, host, identity, manifest, root)["eligible"])
                    self.assertEqual(transport.commands, [])

    def test_live_worker_or_package_manager_keeps_the_bootstrap_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, job = self.fixture(root)
            for processes in ("17 17 S sh\n", "19 19 S apt-get\n"):
                with self.subTest(processes=processes), patch("lurker_lab.environment.bootstrap_recovery.observe", return_value={"status": "terminal", "exit": 100, "root": job}):
                    self.assertFalse(observe_failure(BaseShellOnly(processes), host, identity, manifest, root)["eligible"])

    def test_zero_exit_with_missing_postconditions_requires_current_failure_and_no_live_installer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, job = self.fixture(root)
            atomic_json(root / "hosts" / host.id / "result.json", {"status": "blocked", "lock_retained": True,
                        "reason": "bootstrap completed without a supported Python and Git"})
            with patch("lurker_lab.environment.bootstrap_recovery.observe", return_value={"status": "terminal", "exit": 0, "root": job}):
                proof = observe_failure(BaseShellOnly(), host, identity, manifest, root)
                self.assertTrue(proof["eligible"])
                self.assertEqual(proof["missing_bootstrap"], ["python"])
                present = BaseShellOnly(tools=b"python\t/usr/bin/python3\ngit\t/usr/bin/git\n")
                self.assertFalse(observe_failure(present, host, identity, manifest, root)["eligible"])
                self.assertFalse(observe_failure(BaseShellOnly("19 19 S pkg_add\n"), host, identity, manifest, root)["eligible"])

    def test_zero_exit_recovery_rejects_incomplete_or_untrusted_tool_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host, identity, manifest, job = self.fixture(root)
            atomic_json(root / "hosts" / host.id / "result.json", {"status": "blocked", "lock_retained": True,
                        "reason": "bootstrap completed without a supported Python and Git"})
            with patch("lurker_lab.environment.bootstrap_recovery.observe", return_value={"status": "terminal", "exit": 0, "root": job}):
                for output in (b"python\t\n", b"python\t\ngit\tgit\n", b"python\t\npython\t\n"):
                    with self.subTest(output=output), self.assertRaises(ValueError):
                        observe_failure(BaseShellOnly(tools=output), host, identity, manifest, root)


if __name__ == "__main__":
    unittest.main()
