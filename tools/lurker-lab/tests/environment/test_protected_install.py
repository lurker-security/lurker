import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.environment.protected_install import ROOT_INSTALL, artifact_inventory, install


class ProtectedInstallTests(unittest.TestCase):
    def test_privileged_program_uses_the_same_checked_native_process_functions(self):
        compile(ROOT_INSTALL, "protected-installer", "exec")

    def test_foreign_platform_cannot_start_an_administrator_install(self):
        with patch("subprocess.run") as command:
            with self.assertRaisesRegex(ValueError, "operating system"):
                install("freebsd-guardian", "lklfuse", None, {}, SimpleNamespace(system="Darwin"), None)
            command.assert_not_called()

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
