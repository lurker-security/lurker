from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.records import atomic_json
from lurker_lab.common.version import tools_identity


class VersionTests(unittest.TestCase):
    def test_installed_identity_works_without_a_product_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = {"schema": 1, "commit": "a" * 40, "tree": "b" * 40}
            atomic_json(root / "_build.json", expected)
            with patch("lurker_lab.common.version.files", return_value=root), patch("subprocess.check_output") as git:
                self.assertEqual(tools_identity(), expected)
                git.assert_not_called()


if __name__ == "__main__":
    unittest.main()
