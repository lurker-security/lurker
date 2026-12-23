"""Verify native process and caller-scope checks without starting a mount."""

import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


from lurker_lab.suites.openbsd import openbsd_cryfs_authorization as AUTH
from lurker_lab.suites.openbsd.openbsd_cryfs_case import authorization_accepted


class OpenBSDCryFSAuthorization(unittest.TestCase):
    def test_pilot_requires_product_identity_confinement_foreign_denial_and_cleanup(self):
        commit, digest = "a" * 40, "b" * 64
        report = {
            "commit": commit, "helper_sha256": digest, "status": "passed", "cleanup": "closed-fixture-removed",
            "fixture": "/srv/build/lurker/workspace/test/lurker-cryfs-auth-identifier", "vault": {"uid": 1000, "gid": 1000, "mode": "0700"},
            "access": {"uid": 32767, "public_read_passed": True, "plaintext_read_denied": True},
            "engine": AUTH.confined_engine(b"53 1000 SU cryfs", 53, 1000),
        }
        self.assertTrue(authorization_accepted(report, commit, digest, 1000, 1000, 32767))
        for delta in ({"commit": "z" * 40}, {"helper_sha256": "c" * 64}, {"cleanup": "retained"},
                      {"engine": report["engine"] | {"state": "Su"}},
                      {"access": report["access"] | {"plaintext_read_denied": False}}):
            with self.subTest(delta=delta):
                self.assertFalse(authorization_accepted(report | delta, commit, digest, 1000, 1000, 32767))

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
        row = {"mapper_path": "/var/run/lurker-run/0/folders-1001/session-5-6"}
        with mock.patch.object(AUTH, "run") as run:
            with self.assertRaisesRegex(ValueError, "caller's private native session"):
                AUTH.engine_observation(row, Path("/tmp/source"), Path("/tmp/mount"), 1000)
            run.assert_not_called()

    def test_listing_requires_the_caller_and_the_cryfs_method(self):
        row = {"source_path": "/case/vault", "mountpoint": "/case/mnt", "method": "cryfs", "backend": "cryfs",
               "mapper_path": f"/var/run/lurker-run/0/folders-{os.getuid()}/session-51-61", "suspended": False,
               "filesystem_type": "cryfs", "privilege_mode": "privileged", "readonly": False}
        with mock.patch.object(AUTH, "helper", return_value={"volumes": [row]}) as helper:
            self.assertEqual(AUTH.owned_listing("/case/vault", "/case/mnt"), [row])
            for change in ({"mapper_path": "/foreign/session-51-61"}, {"method": "gocryptfs"}, {"backend": "pefs"},
                           {"suspended": True}, {"mountpoint": "/case/other"}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    helper.return_value = {"volumes": [row | change]}
                    AUTH.owned_listing("/case/vault", "/case/mnt")

    def test_close_requires_the_original_live_session(self):
        original = {"mapper_path": "session-51-61"}
        for rows in ([original], [], [{"mapper_path": "session-52-62"}]):
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as root, \
                    mock.patch.object(AUTH, "helper") as helper, \
                    mock.patch.object(AUTH, "owned_listing", side_effect=[[original], rows, []]), \
                    mock.patch.object(AUTH, "engine_observation", return_value={}), \
                    mock.patch.object(AUTH, "foreign_access", return_value={}), \
                    mock.patch.object(os.path, "ismount", side_effect=[True, True, False]):
                fixture = Path(root) / "fixture"
                (fixture / "vault").mkdir(mode=0o700, parents=True)
                (fixture / "mounted").mkdir(mode=0o700)
                result = AUTH.exercise(fixture, "a" * 40, "b" * 64)
                actions = [call.args[1]["action"] for call in helper.call_args_list]
                if rows == [original]:
                    self.assertEqual(actions, ["create", "mount", "unmount"])
                    self.assertEqual(result["cleanup"], "closed-fixture-removed")
                    self.assertFalse(fixture.exists())
                else:
                    self.assertEqual(actions, ["create", "mount"])
                    self.assertEqual(result["status"], "failed")
                    self.assertEqual(result["cleanup"], "retained")
                    self.assertTrue(fixture.exists())

    def test_rechecks_the_original_session_after_observing_confinement(self):
        row = {"mapper_path": "/var/run/lurker-run/0/folders-1000/session-5-6"}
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
