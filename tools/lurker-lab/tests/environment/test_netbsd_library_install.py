import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import read_json
from lurker_lab.environment.netbsd_library_install import NATIVE_PYTHON, NAMES, ROOT_SCRIPT, execute


class NetBSDLibraryInstallTests(unittest.TestCase):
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
