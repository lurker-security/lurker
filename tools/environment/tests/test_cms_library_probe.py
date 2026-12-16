import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest


class CMSLibraryTests(unittest.TestCase):
    def test_matching_native_library_restores_authenticated_payload_and_rejects_wrong_version(self):
        candidates = [shutil.which("openssl"), "/usr/local/bin/eopenssl40", "/usr/local/bin/openssl",
                      "/usr/pkg/bin/openssl", "/opt/homebrew/opt/openssl@4/bin/openssl"]
        errors = []
        for executable in candidates:
            if not executable or not Path(executable).is_file():
                continue
            output = subprocess.run([executable, "version"], capture_output=True, text=True, timeout=30)
            fields = output.stdout.split()
            if output.returncode or len(fields) < 2 or fields[0] != "OpenSSL":
                continue
            version = fields[1]
            modules = subprocess.run([executable, "info", "-modulesdir"], capture_output=True, text=True, timeout=30)
            directories = [Path(executable).resolve().parent.parent / name for name in ("lib", "lib64")]
            if modules.returncode == 0 and Path(modules.stdout.strip()).is_absolute():
                directories.insert(0, Path(modules.stdout.strip()).parent)
            paths = sorted({path.resolve() for directory in directories for pattern in ("libcrypto.so*", "libcrypto.*.dylib")
                            for path in directory.glob(pattern) if path.is_file()})
            for path in paths:
                argv = [sys.executable, "-m", "lurker_lab.common.checks.cms_library_probe", str(path), version]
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
