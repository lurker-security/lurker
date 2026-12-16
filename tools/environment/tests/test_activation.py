from pathlib import Path
import subprocess
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.environment.activation import prepare


class ActivationTests(unittest.TestCase):
    def test_repeat_is_unchanged_and_user_edits_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory, patch("shutil.which", return_value=None):
            root = Path(directory)
            checkout = root / "repo"
            subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
            env = {"PATH": "/usr/bin:/bin", "JAVA_HOME": "/path with spaces/jdk"}
            first, _ = prepare(checkout, env, root / "cache", root, apply=True)
            self.assertEqual(len(first), 2)
            content = (checkout / ".envrc").read_bytes()
            self.assertIn(b"'/path with spaces/jdk'", content)
            again, _ = prepare(checkout, env, root / "cache", root, apply=True)
            self.assertEqual(again, [])
            self.assertEqual((checkout / ".envrc").read_bytes(), content)
            (checkout / ".envrc").write_text("# developer edit\n")
            changes, record = prepare(checkout, env, root / "cache", root, apply=True)
            self.assertEqual(changes, [])
            self.assertEqual(record["status"], "blocked")
            self.assertTrue(record["observed"]["foreign"])
            self.assertEqual((checkout / ".envrc").read_text(), "# developer edit\n")

    @unittest.skipUnless(shutil.which("direnv"), "requires direnv")
    def test_repeat_does_not_reauthorize_and_explicit_denial_survives_apply(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            checkout = root / "repo"
            subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
            env = {"PATH": os.environ["PATH"]}
            with patch.dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root / ".config"),
                            XDG_DATA_HOME=str(root / ".local/share"), XDG_CACHE_HOME=str(root / ".cache")):
                first, record = prepare(checkout, env, root / "cache", root, apply=True)
                self.assertEqual(record["status"], "ready")
                self.assertEqual(first[-1]["id"], "development-direnv-allow")
                again, record = prepare(checkout, env, root / "cache", root, apply=True)
                self.assertEqual(again, [])
                self.assertEqual(record["status"], "ready")
                subprocess.run(["direnv", "deny", str(checkout)], check=True, cwd=checkout)
                again, record = prepare(checkout, env, root / "cache", root, apply=True)
                self.assertEqual(again, [])
                self.assertEqual(record["observed"]["authorization"], "denied")
                self.assertEqual(record["status"], "blocked")

    @unittest.skipUnless(shutil.which("direnv"), "requires direnv")
    def test_activation_through_a_linked_workspace_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "srv").symlink_to("opt")
            (root / "opt").mkdir()
            checkout = root / "srv" / "repo"
            subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
            with patch.dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root / ".config"),
                            XDG_DATA_HOME=str(root / "data"), XDG_CACHE_HOME=str(root / "cache")):
                for apply in (True, False):
                    _, record = prepare(checkout, {"PATH": os.environ["PATH"]}, root / "cache", root, apply=apply)
                    self.assertEqual(record["observed"]["authorization"], "allowed")
                    self.assertEqual(record["status"], "ready")

    def test_verify_does_not_create_missing_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root / "repo")], check=True)
            changes, record = prepare(root / "repo", {"PATH": "/bin"}, root / "cache", root, apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(record["status"], "blocked")
            self.assertFalse((root / "cache").exists())

    def test_legacy_direnv_revocation_is_respected_even_when_environment_changes(self):
        with tempfile.TemporaryDirectory() as directory, patch("shutil.which", return_value="/unused/direnv"):
            root = Path(directory)
            checkout = root / "repo"
            subprocess.run(["git", "init", "--quiet", str(checkout)], check=True)
            env = {"PATH": "/bin"}
            with patch("lurker_lab.environment.activation.authorization", return_value="allowed"):
                _, record = prepare(checkout, env, root / "cache", root, apply=True)
                self.assertEqual(record["status"], "ready")
            before = (checkout / ".envrc").read_bytes()
            with patch("lurker_lab.environment.activation.authorization", return_value="pending"):
                for environment in (env, env | {"JAVA_HOME": "/new/jdk"}):
                    changes, record = prepare(checkout, environment, root / "cache", root, apply=True)
                    self.assertEqual(changes, [])
                    self.assertEqual(record["observed"]["authorization"], "denied")
                    self.assertEqual(record["status"], "blocked")
                    self.assertEqual((checkout / ".envrc").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
