import os
from pathlib import Path
import pwd
import subprocess
import tempfile
import unittest

PREPARE_ROOT = (Path(__file__).resolve().parents[1] / "src/ansible/files/workspace.sh").read_text()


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
