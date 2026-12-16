import os
from pathlib import Path
import pwd
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.transport.ssh import RemoteCommandError
from lurker_lab.environment.bootstrap import PREPARE_ROOT
from lurker_lab.environment.cli import run_host


class SetupRootTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.home / "build space" / "lurker"
        self.login = pwd.getpwuid(os.getuid()).pw_name

    def prepare(self, owner=""):
        # Execute the remote script as the test login, without sudo or SSH.
        return subprocess.run(["/bin/sh", "-c", PREPARE_ROOT, "test", str(self.root), owner, str(self.home)],
                              env={"SUDO_UID": str(os.getuid())},
                              capture_output=True, text=True)

    def test_create_and_repeat_change_only_the_leaf(self):
        result = self.prepare(self.login)
        self.assertEqual(result.returncode, 0, result.stderr)
        info = self.root.stat()
        self.assertEqual((info.st_uid, info.st_mode & 0o777), (os.getuid(), 0o700))
        self.assertEqual(self.root.parent.stat().st_mode & 0o777, 0o755)
        child = self.root / "existing"
        child.write_text("keep")
        child.chmod(0o600)
        self.root.chmod(0o755)
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.root.stat().st_gid, info.st_gid)
        self.assertEqual(child.read_text(), "keep")
        self.assertEqual(child.stat().st_mode & 0o777, 0o600)

    def test_login_mismatch_creates_nothing(self):
        self.assertEqual(self.prepare(f"other_{self.login}").returncode, 73)
        self.assertFalse(self.root.parent.exists())

    def test_linked_parent_allows_missing_and_existing_workspace(self):
        physical = self.home / "opt/srv"
        physical.mkdir(parents=True)
        (self.home / "srv").symlink_to("opt/srv")
        self.root = self.home / "srv/build/lurker"
        for _ in range(2):
            result = self.prepare(self.login)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(self.root.samefile(physical / "build/lurker"))
            self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertTrue((self.home / "srv").is_symlink())

    def test_linked_workspace_and_redirect_to_home_are_rejected(self):
        self.root.parent.mkdir()
        self.root.symlink_to(self.home)
        self.assertEqual(self.prepare().returncode, 73)
        (self.home / "alias").symlink_to(self.home.parent)
        self.root = self.home / "alias" / self.home.name
        self.assertEqual(self.prepare().returncode, 73)

    def test_dangling_parent_does_not_create_a_target(self):
        target = self.home / "absent"
        self.root.parent.symlink_to(target)
        self.assertNotEqual(self.prepare().returncode, 0)
        self.assertFalse(target.exists())

    def test_apply_provisions_before_bootstrap_and_releases_lock_on_refusal(self):
        site = load_site(Path(__file__).resolve().parents[2] / "conf/site.toml.example")
        host = site.hosts["debian"]
        identity = SimpleNamespace(home="/home/tester", sudo="/usr/bin/sudo")
        manifest = {"action": "apply", "operation": "test", "tokens": {"debian": "a" * 32}}
        lock = Mock()
        with (patch("lurker_lab.environment.cli.SSH") as ssh,
              patch("lurker_lab.environment.cli.HostLock", return_value=lock),
              patch("lurker_lab.environment.cli.bootstrap") as install):
            ssh.return_value.run.side_effect = RemoteCommandError("cannot create output_root", 73)
            result = run_host(SimpleNamespace(setup_owner="tester"), host, identity, {}, self.home, manifest)
        ssh.return_value.run.assert_called_once_with(
            [identity.sudo, "-n", "/bin/sh", "-c", PREPARE_ROOT, "lurker-setup",
             "/srv/build/lurker", "tester", identity.home])
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["lock_retained"])
        lock.release.assert_called_once()
        install.assert_not_called()
