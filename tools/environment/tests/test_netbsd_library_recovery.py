from dataclasses import asdict, replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.environment.netbsd_library_recovery import reconcile


class NetBSDLibraryRecoveryTests(unittest.TestCase):
    def fixture(self, root):
        job = root / "work/operations/20261207T003914Z-46870c06"
        job.mkdir(parents=True)
        host = load_site(Path(__file__).resolve().parents[2] / "common/examples/site.toml").hosts["netbsd"]
        identity = Identity("netbsd", "NetBSD", "amd64", "11.1", "netbsd", "11.1", 1300, "/home/user", "machine", "boot", "/usr/pkg/bin/sudo")
        owner = {"schema": 1, "operation": job.name, "token": "a" * 32,
                 "machine": identity.machine, "boot": identity.boot, "uid": identity.uid, "host_id": identity.host_id}
        request = {"schema": 1, "action": "apply", "operation": job.name, "token": owner["token"],
                   "host": asdict(host), "identity": identity.record()}
        path = root / "work/request.json"
        atomic_json(path, request)
        digest = sha256_file(path)
        path.rename(root / "work" / (digest + ".json"))
        atomic_json(job / "install-netbsd-fuse.json", {"request": {"action": "install", "lock": owner}})
        return job, digest, identity, owner

    def test_recovery_uses_original_lock_only_after_a_fresh_matching_native_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            job, digest, identity, owner = self.fixture(Path(temporary))
            with patch("lurker_lab.environment.netbsd_library_recovery.subprocess.check_output", return_value=b"native probe"), \
                 patch("lurker_lab.environment.netbsd_library_recovery.parse_identity", return_value=identity), \
                 patch("lurker_lab.environment.netbsd_library_recovery.execute", return_value={"observed": {"status": "ready"}}) as execute:
                self.assertEqual(reconcile(job, digest, owner["token"]), {"status": "ready"})
                execute.assert_called_once_with(identity, owner, job, recover=True)

    def test_changed_boot_request_or_lock_cannot_invoke_native_recovery(self):
        for mutation in ("boot", "request", "lock"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                job, digest, identity, owner = self.fixture(Path(temporary))
                if mutation == "request":
                    (job.parent.parent / (digest + ".json")).write_bytes(b"changed")
                elif mutation == "lock":
                    atomic_json(job / "install-netbsd-fuse.json", {"request": {"action": "install", "lock": owner | {"token": "foreign"}}})
                with patch("lurker_lab.environment.netbsd_library_recovery.subprocess.check_output", return_value=b"native probe"), \
                     patch("lurker_lab.environment.netbsd_library_recovery.parse_identity", return_value=replace(identity, boot="changed") if mutation == "boot" else identity), \
                     patch("lurker_lab.environment.netbsd_library_recovery.execute") as execute:
                    with self.assertRaises(ValueError):
                        reconcile(job, digest, owner["token"])
                    execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
