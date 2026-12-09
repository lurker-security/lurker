"""Verify native process and caller-scope checks without starting a mount."""

import importlib.util
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).resolve().parents[1] / "test-openbsd-cryfs-authorization.py"
SPEC = importlib.util.spec_from_file_location("openbsd_cryfs_authorization", SOURCE)
AUTH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTH)


class OpenBSDCryFSAuthorization(unittest.TestCase):
    def test_foreign_reader_does_not_accept_an_absent_or_readable_target(self):
        with tempfile.TemporaryDirectory() as root:
            public = Path(root) / "public"
            public.write_bytes(AUTH.PAYLOAD)
            for target in (public, Path(root) / "missing"):
                with self.subTest(target=target):
                    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", AUTH.FOREIGN_READ,
                                             str(os.getuid()), str(public), str(target)], capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")

    def test_requires_live_caller_owned_accounting_name_and_locked_unveil(self):
        self.assertTrue(AUTH.confined_engine(b"53 1000 SU cryfs\n", 53, 1000)["unveil_locked"])
        for row in (b"54 1000 SU cryfs", b"53 0 SU cryfs", b"53 1000 Su cryfs", b"53 1000 ZU cryfs",
                    b"53 1000 SU sleep", b"53 1000 SU cryfs\n53 1000 SU cryfs"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                AUTH.confined_engine(row, 53, 1000)

    def test_rejects_foreign_registry_before_the_elevated_read(self):
        row = {"mapper_path": "/var/run/lurker-folders-1001/session-5-6"}
        with mock.patch.object(AUTH, "run") as run:
            with self.assertRaisesRegex(ValueError, "caller's private native session"):
                AUTH.engine_observation(row, Path("/tmp/source"), Path("/tmp/mount"), 1000)
            run.assert_not_called()

    def test_rechecks_the_original_session_after_observing_confinement(self):
        row = {"mapper_path": "/var/run/lurker-folders-1000/session-5-6"}
        source, mount = Path("/tmp/source"), Path("/tmp/mount")
        session = {"source": str(source), "mountpoint": str(mount), "backend": "cryfs",
                   "mount_identity": "openbsd-test-fsid", "process": {"pid": 53}}
        raw = json.dumps(session).encode()
        with mock.patch.object(AUTH, "run", side_effect=[raw, b"53 1000 SU cryfs", raw]):
            self.assertEqual(AUTH.engine_observation(row, source, mount, 1000)["pid"], 53)
        with mock.patch.object(AUTH, "run", side_effect=[raw, b"53 1000 SU cryfs", b"{}"]):
            with self.assertRaisesRegex(ValueError, "changed during process observation"):
                AUTH.engine_observation(row, source, mount, 1000)


if __name__ == "__main__":
    unittest.main()
