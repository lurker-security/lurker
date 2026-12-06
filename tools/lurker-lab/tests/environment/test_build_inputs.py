from pathlib import Path
import subprocess
import tempfile
import unittest

from lurker_lab.environment.build_inputs import fingerprint


class BuildInputTests(unittest.TestCase):
    def test_recipe_and_toolchain_changes_have_distinct_cache_identities(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            (root / "builder.py").write_text("approved builder\n")
            subprocess.run(["git", "-C", str(root), "add", "builder.py"], check=True)
            first, record = fingerprint(root, ["builder.py"], {"compiler": "one"})
            (root / "untracked").write_text("ignored")
            self.assertEqual(fingerprint(root, ["builder.py"], {"compiler": "one"})[0], first)
            self.assertNotEqual(fingerprint(root, ["builder.py"], {"compiler": "two"})[0], first)
            (root / "builder.py").write_text("changed builder\n")
            self.assertNotEqual(fingerprint(root, ["builder.py"], {"compiler": "one"})[0], first)
            self.assertEqual(set(record["files"]), {"builder.py"})
            with self.assertRaisesRegex(ValueError, "empty"):
                fingerprint(root, ["absent"], {})


if __name__ == "__main__":
    unittest.main()
