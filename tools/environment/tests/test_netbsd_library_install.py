import json
import ast
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json, json_bytes, read_json
from lurker_lab.environment.netbsd_library_install import NATIVE_PYTHON, NAMES, ROOT_SCRIPT, execute, observe
from lurker_lab.environment.netbsd_library_transaction import BACKUPS


class NetBSDLibraryInstallTests(unittest.TestCase):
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

    def test_observation_rejects_changed_or_unsafe_protected_artifacts(self):
        import hashlib
        for mutation in ("changed", "unsafe", "missing", "foreign-manifest"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                files = {name: {"sha256": hashlib.sha256(b"library").hexdigest(), "bytes": 7} for name in NAMES}
                if mutation == "unsafe":
                    files["../foreign"] = files[NAMES[0]]
                elif mutation == "missing":
                    files.pop(NAMES[0])
                manifest = {"schema": 1, "role": "netbsd-fuse", "files": files}
                key = hashlib.sha256(json_bytes(manifest)).hexdigest()
                prefix = root / "prefix"
                directory = prefix / key
                directory.mkdir(parents=True)
                for name in NAMES:
                    (directory / name).write_bytes(b"changed" if mutation == "changed" else b"library")
                atomic_json(directory / ".installation.json", manifest)
                receipt = root / "receipt.json"
                record = {"schema": 1, "role": "netbsd-fuse", "status": "installed", "artifact": key,
                          "manifest": str(directory / ".installation.json"), "libraries": {
                              name: {"target": "/usr/lib/" + name + ".0", "alias": "/usr/lib/" + name,
                                     "before_sha256": "a" * 64, "after_sha256": "b" * 64,
                                     "backup": BACKUPS + "/" + "a" * 64, "mode": 0o444, "uid": 0, "gid": 0} for name in NAMES}}
                if mutation == "foreign-manifest":
                    record["manifest"] = "/etc/foreign"
                atomic_json(receipt, record)
                with patch("lurker_lab.environment.netbsd_library_install.PREFIX", prefix), \
                     patch("lurker_lab.environment.netbsd_library_install.RECEIPT", receipt), \
                     patch("lurker_lab.environment.netbsd_library_install.trusted_path"):
                    with self.assertRaises(ValueError):
                        observe()

    def test_native_installer_uses_fixed_isolated_root_python_and_a_frozen_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            output.mkdir()
            for name in NAMES:
                (output / name).write_bytes(b"native library fixture")
            identity = SimpleNamespace(system="NetBSD", sudo="/usr/pkg/bin/sudo")
            owner = {"uid": 1300, "token": "original"}

            def run(argv, *, input, capture_output, timeout):
                self.assertEqual(argv, [identity.sudo, "-n", NATIVE_PYTHON, "-I", "-S", "-c", ROOT_SCRIPT])
                request = json.loads(input)
                self.assertEqual(request["action"], "install")
                self.assertEqual(request["lock"], owner)
                self.assertEqual(set(request["files"]), set(NAMES))
                self.assertEqual(read_json(root / "install-netbsd-fuse.json")["status"], "started")
                return subprocess.CompletedProcess(argv, 0, b'{"changed":true,"status":"installed"}', b"")

            with patch("lurker_lab.environment.netbsd_library_install.trusted_path"), \
                 patch("lurker_lab.environment.netbsd_library_install.os.access", return_value=True), \
                 patch("lurker_lab.environment.netbsd_library_install.subprocess.run", side_effect=run):
                record = execute(identity, owner, root, output=output)
            self.assertEqual(record["status"], "ready")
            self.assertTrue(record["observed"]["changed"])
            compile(ROOT_SCRIPT, "native-netbsd-library-installer", "exec")

    def test_wrong_os_or_missing_output_cannot_invoke_sudo(self):
        with patch("lurker_lab.environment.netbsd_library_install.subprocess.run") as run:
            for identity in (SimpleNamespace(system="Darwin"), SimpleNamespace(system="NetBSD")):
                with self.assertRaises(ValueError):
                    execute(identity, {}, "/unused")
            run.assert_not_called()

    def test_native_failure_keeps_its_record_for_recovery(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch("lurker_lab.environment.netbsd_library_install.trusted_path"), \
             patch("lurker_lab.environment.netbsd_library_install.os.access", return_value=True), \
             patch("lurker_lab.environment.netbsd_library_install.subprocess.run", return_value=subprocess.CompletedProcess([], 1, b"", b"live native mappings")):
            with self.assertRaisesRegex(RuntimeError, "live native mappings"):
                execute(SimpleNamespace(system="NetBSD", sudo="sudo"), {}, temporary, recover=True)
            record = read_json(Path(temporary) / "recover-netbsd-fuse.json")
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["request"]["action"], "recover")


if __name__ == "__main__":
    unittest.main()
