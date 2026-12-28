import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lurker_env.common.checks.cms_probe import LIBRARY_CHILD, libraries, openssl_version
from lurker_env.common.checks.probe_commands import ProbeCommands
from lurker_env.common.checks.probes import resolve_tool, tool_environment
from lurker_env.environment.profiles import load_profile, select_tools


class CMSLibraryTests(unittest.TestCase):
    def test_only_native_library_names_within_the_selected_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib").mkdir()
            for name in ("libcrypto.dylib", "libcrypto.99.dylib", "libcrypto.so.99", "libcrypto.so.old"):
                (root / "lib" / name).touch()
            paths = libraries(root / "bin/openssl", ProbeCommands(root, os.environ))
            self.assertEqual([path.name for path in paths], ["libcrypto.99.dylib", "libcrypto.dylib", "libcrypto.so.99"])

    def test_accepts_openssl_at_or_above_the_cms_minimum(self):
        self.assertIsNone(openssl_version("LibreSSL 4.0"))
        self.assertIsNone(openssl_version("OpenSSL 1.1.1w"))
        self.assertEqual(openssl_version("OpenSSL 3.0.0"), "3.0.0")
        self.assertEqual(openssl_version("OpenSSL 10.0.1"), "10.0.1")

    def test_matching_native_library_restores_authenticated_payload_and_rejects_wrong_version(self):
        profile = {}
        if sys.platform.startswith("openbsd"):
            profile = load_profile("openbsd")
        elif sys.platform == "darwin":
            profile = load_profile("macos")
        host = SimpleNamespace(tools=select_tools(profile, {}))
        candidates = [shutil.which("openssl"), resolve_tool("openssl", host, tool_environment(host, profile))]
        errors = []
        trace = ProbeCommands(self.enterContext(tempfile.TemporaryDirectory()), os.environ)
        for executable in candidates:
            if not executable or not Path(executable).is_file():
                continue
            output = trace.run("version", [executable, "version"])
            version = openssl_version(output.stdout.decode()) if output is not None and output.returncode == 0 else None
            if not version:
                continue
            for path in libraries(executable, trace):
                argv = [sys.executable, "-IB", "-c", LIBRARY_CHILD, str(Path(__file__).resolve().parents[1] / "src"), str(path), version]
                result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
                if result.returncode:
                    errors.append((str(path), result.returncode, result.stdout, result.stderr))
                    continue
                observed = json.loads(result.stdout)
                self.assertTrue(observed["round_trip"])
                self.assertTrue(observed["aes_256_gcm"])
                self.assertTrue(observed["key_round_trip"])
                self.assertTrue(observed["passphrase_round_trip"])
                self.assertEqual(observed["version"], version)
                self.assertEqual(len(observed["sha256"]), 64)
                mismatch = subprocess.run(argv[:-1] + ["0.0.0"], capture_output=True, text=True, timeout=30)
                self.assertEqual(mismatch.returncode, 2)
                self.assertIn("differs", json.loads(mismatch.stdout)["reason"])
                return
        self.fail("No matching native CMS library completed its probe: " + repr(errors))


if __name__ == "__main__":
    unittest.main()
