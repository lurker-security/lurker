import json
import ast
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.netbsd_library_rollback import NATIVE_PYTHON, ROOT_SCRIPT, execute


class NetBSDLibraryRollbackTests(unittest.TestCase):
    def test_new_root_directories_have_explicit_modes_under_a_private_job_umask(self):
        definition = next(node for node in ast.parse(ROOT_SCRIPT).body if isinstance(node, ast.FunctionDef) and node.name == "directory")
        namespace = {"Path": Path, "trusted": lambda path: None}
        exec(compile(ast.Module(body=[definition], type_ignores=[]), "native-directory-helper", "exec"), namespace)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root.stat().st_mode & 0o777
            old = os.umask(0o077)
            try:
                namespace["directory"](root / "public/nested")
                namespace["directory"](root / "private", 0o700)
            finally:
                os.umask(old)
            self.assertEqual((root / "public").stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / "public/nested").stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / "private").stat().st_mode & 0o777, 0o700)
            self.assertEqual(root.stat().st_mode & 0o777, original)

    def test_rollback_uses_fixed_isolated_root_python_and_a_frozen_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            identity = SimpleNamespace(system="NetBSD", sudo="/usr/pkg/bin/sudo")
            owner = {"uid": 1300, "token": "original"}

            def run(argv, *, input, capture_output, timeout):
                self.assertEqual(argv, [identity.sudo, "-n", NATIVE_PYTHON, "-I", "-S", "-c", ROOT_SCRIPT])
                request = json.loads(input)
                self.assertEqual(request, {"schema": 1, "action": "recover", "lock": owner})
                self.assertEqual(read_json(root / "recover-netbsd-fuse.json")["status"], "started")
                return subprocess.CompletedProcess(argv, 0, b'{"changed":true,"status":"ready"}', b"")

            with patch("lurker_lab.environment.netbsd_library_rollback.trusted_path"), \
                 patch("lurker_lab.environment.netbsd_library_rollback.os.access", return_value=True), \
                 patch("lurker_lab.environment.netbsd_library_rollback.subprocess.run", side_effect=run):
                record = execute(identity, owner, root)
            self.assertEqual(record["status"], "ready")
            self.assertTrue(record["observed"]["changed"])
            compile(ROOT_SCRIPT, "native-netbsd-library-rollback", "exec")

    def test_wrong_os_cannot_invoke_sudo(self):
        with patch("lurker_lab.environment.netbsd_library_rollback.subprocess.run") as run:
            with self.assertRaises(ValueError):
                execute(SimpleNamespace(system="Darwin"), {}, "/unused")
            run.assert_not_called()

    def test_native_failure_keeps_its_record_for_recovery(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch("lurker_lab.environment.netbsd_library_rollback.trusted_path"), \
             patch("lurker_lab.environment.netbsd_library_rollback.os.access", return_value=True), \
             patch("lurker_lab.environment.netbsd_library_rollback.subprocess.run", return_value=subprocess.CompletedProcess([], 1, b"", b"live native mappings")):
            with self.assertRaisesRegex(RuntimeError, "live native mappings"):
                execute(SimpleNamespace(system="NetBSD", sudo="sudo"), {}, temporary)
            record = read_json(Path(temporary) / "recover-netbsd-fuse.json")
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["request"]["action"], "recover")


if __name__ == "__main__":
    unittest.main()
