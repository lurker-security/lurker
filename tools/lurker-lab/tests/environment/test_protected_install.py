import hashlib
from pathlib import Path
import tempfile
import unittest

from lurker_lab.environment.protected_install import artifact_inventory


class ProtectedInstallTests(unittest.TestCase):
    def test_inventory_hashes_every_regular_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "licenses").mkdir()
            (root / "driver").write_bytes(b"ELF")
            (root / "licenses/notice").write_bytes(b"copyright")
            inventory = artifact_inventory(root)
            self.assertEqual(set(inventory), {"driver", "licenses/notice"})
            self.assertEqual(inventory["driver"], {"bytes": 3, "sha256": hashlib.sha256(b"ELF").hexdigest()})
            (root / "licenses/escape").symlink_to("/etc/passwd")
            with self.assertRaisesRegex(ValueError, "symbolic"):
                artifact_inventory(root)


if __name__ == "__main__":
    unittest.main()
