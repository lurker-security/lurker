import ast
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lurker_env.environment.protected_install import (
    ROOT_INSTALL,
    artifact_inventory,
    install,
    replacement_required,
)


class ProtectedInstallTests(unittest.TestCase):
    def test_new_artifact_directories_keep_their_explicit_modes_under_a_private_umask(self):
        definition = next(node for node in ast.parse(ROOT_INSTALL).body if isinstance(node, ast.FunctionDef) and node.name == "protected_directory")
        namespace = {"Path": Path, "trusted": lambda path: None}
        exec(compile(ast.Module(body=[definition], type_ignores=[]), "protected-directory-helper", "exec"), namespace)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root.stat().st_mode & 0o777
            old = os.umask(0o077)
            try:
                namespace["protected_directory"](root / "public/nested")
                namespace["protected_directory"](root / "private", 0o700)
            finally:
                os.umask(old)
            self.assertEqual((root / "public").stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / "public/nested").stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / "private").stat().st_mode & 0o777, 0o700)
            self.assertEqual(root.stat().st_mode & 0o777, original)

    def test_privileged_program_uses_the_same_checked_native_process_functions(self):
        compile(ROOT_INSTALL, "protected-installer", "exec")

    def test_linux_filesystem_publication_tracks_the_artifact_even_with_identical_binaries(self):
        target = Path("/new/lurker-fs")
        old = {"sha256": "same", "link": "/previous/lurker-fs"}
        self.assertTrue(replacement_required("linux-filesystem", old, "same", target))
        self.assertTrue(replacement_required("linux-filesystem", old | {"link": None}, "same", target))
        self.assertFalse(replacement_required("linux-filesystem", old | {"link": str(target)}, "same", target))
        self.assertFalse(replacement_required("linux-ufs2", old, "same", target))
        self.assertTrue(replacement_required("freebsd-guardian", old, "same", target))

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
