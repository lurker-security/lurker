from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.environment.build_inputs import checkout, compatible_retained_inputs, fingerprint


class BuildInputTests(unittest.TestCase):
    def test_build_origin_keeps_product_and_tool_commits_separate(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch("lurker_lab.environment.build_inputs.checkout_source", return_value={"commit": "product", "tree": "tree"}):
            _, record = checkout({"action": "apply", "source": {"commit": "product"},
                                  "tools_commit": "tools", "bundle_path": "bundle", "git": "git"}, directory)
            self.assertEqual(record, {"commit": "product", "tree": "tree", "tools_commit": "tools"})

    def test_retained_driver_keeps_its_build_origin_when_unrelated_packages_change(self):
        original = {"files": {"builder": "a" * 64}, "context": {"platform": {"system": "Linux", "arch": "x86_64"},
                                                                 "packages": {"gcc": "14", "age": "1.2"}}}
        requested = {"files": dict(original["files"]), "context": dict(original["context"], packages={"gcc": "14", "age": "1.4"})}
        requested["context"]["native_cohort"] = {"unrelated": "2"}
        self.assertTrue(compatible_retained_inputs(original, requested))
        requested["context"]["upstream"] = {"sha256": "f" * 64}
        self.assertFalse(compatible_retained_inputs(original, requested))
        requested["context"].pop("upstream")
        requested["files"]["builder"] = "b" * 64
        self.assertFalse(compatible_retained_inputs(original, requested))
        requested["files"] = dict(original["files"])
        requested["context"]["platform"] = {"system": "Linux", "arch": "arm64"}
        self.assertFalse(compatible_retained_inputs(original, requested))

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
            with self.assertRaisesRegex(ValueError, "missing tracked prerequisite input: moved.py"):
                fingerprint(root, ["builder.py", "moved.py"], {})


if __name__ == "__main__":
    unittest.main()
