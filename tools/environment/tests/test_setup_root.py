import grp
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
        self.group = grp.getgrgid(os.getgid()).gr_name

    def prepare(self, owner=""):
        # Execute the remote script as the test login, without sudo or SSH.
        return subprocess.run(["/bin/sh", "-c", PREPARE_ROOT, "test", str(self.root), owner, str(self.home)],
                              env={"SUDO_UID": str(os.getuid()), "SUDO_GID": str(os.getgid())},
                              capture_output=True, text=True)

    def test_create_and_repeat_change_only_the_leaf(self):
        result = self.prepare(f"{self.login}:{self.group}")
        self.assertEqual(result.returncode, 0, result.stderr)
        info = self.root.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (os.getuid(), os.getgid(), 0o700))
        self.assertEqual(self.root.parent.stat().st_mode & 0o777, 0o755)
        child = self.root / "existing"
        child.write_text("keep")
        child.chmod(0o600)
        self.root.chmod(0o755)
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(child.read_text(), "keep")
        self.assertEqual(child.stat().st_mode & 0o777, 0o600)

    def test_mismatch_and_linked_parent_create_nothing(self):
        self.assertEqual(self.prepare(f"other_{self.login}:{self.group}").returncode, 73)
        self.assertFalse(self.root.parent.exists())
        self.root.parent.symlink_to(self.home)
        self.assertEqual(self.prepare().returncode, 73)
        self.assertFalse((self.home / "lurker").exists())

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
            result = run_host(SimpleNamespace(setup_owner="tester:builders"), host, identity, {}, self.home, manifest)
        ssh.return_value.run.assert_called_once_with(
            [identity.sudo, "-n", "/bin/sh", "-c", PREPARE_ROOT, "lurker-setup",
             "/srv/build/lurker", "tester:builders", identity.home])
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["lock_retained"])
        lock.release.assert_called_once()
        install.assert_not_called()
