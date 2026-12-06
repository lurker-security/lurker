from pathlib import Path
import subprocess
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

    def test_verify_does_not_create_missing_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root / "repo")], check=True)
            changes, record = prepare(root / "repo", {"PATH": "/bin"}, root / "cache", root, apply=False)
            self.assertEqual(changes, [])
            self.assertEqual(record["status"], "blocked")
            self.assertFalse((root / "cache").exists())


if __name__ == "__main__":
    unittest.main()
