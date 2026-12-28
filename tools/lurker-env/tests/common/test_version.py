import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lurker_env.common.records import atomic_json
from lurker_env.common.version import tools_identity


class VersionTests(unittest.TestCase):
    def test_installed_identity_works_without_a_product_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "__init__.py").write_bytes(b"# installed package\n")
            expected = {"schema": 1, "commit": "a" * 40, "tree": "b" * 40,
                        "files": {"__init__.py": hashlib.sha256((root / "__init__.py").read_bytes()).hexdigest()}}
            atomic_json(root / "_build.json", expected)
            with patch("lurker_env.common.version.files", return_value=root), patch("subprocess.check_output") as git:
                self.assertEqual(tools_identity(), expected)
                git.assert_not_called()
                (root / "__init__.py").write_text("changed source")
                with self.assertRaisesRegex(ValueError, "source changed"):
                    tools_identity()


if __name__ == "__main__":
    unittest.main()
