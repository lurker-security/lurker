from pathlib import Path
from unittest.mock import patch
import json
import os
import tempfile
import subprocess
import unittest

from lurker_build.common.inventory import load_site
from lurker_build.common.lock import HostLock, LOCK_SCRIPT, availability
from lurker_build.common.transport.ssh import Identity, SSH


class LockTests(unittest.TestCase):
    def test_availability_names_the_owner_without_acquiring_or_exposing_its_token(self):
        host = load_site(Path(__file__).resolve().parents[2] / "tests/fixtures/local-site.toml").hosts["freebsd"]
        identity = Identity("freebsd", "FreeBSD", "amd64", "15.2", "freebsd", "15.2", 1300,
                            "/home/operator", "machine", "boot", "/usr/local/bin/sudo")
        with patch("lurker_build.common.lock.HostLock") as lock:
            lock.return_value.inspect.return_value = {"operation": "setup-original", "uid": 1300, "token": "private-token"}
            result = availability(SSH(host), identity)
            self.assertFalse(result["available"])
            self.assertIn("setup-original", result["problem"])
            self.assertNotIn("private-token", str(result))
            lock.return_value.acquire.assert_not_called()
            lock.return_value.release.assert_not_called()
            lock.return_value.inspect.return_value = None
            self.assertTrue(availability(SSH(host), identity)["available"])

    def test_fresh_host_lock_is_private_and_shared_by_every_role(self):
        # Exercise the shell without sudo, under a test-owned prefix.
        with tempfile.TemporaryDirectory() as directory:
            script = LOCK_SCRIPT.replace("-user root", f"-user {os.getuid()}")
            for system in ("Darwin", "Linux", "FreeBSD"):
                root = Path(directory) / system
                root.mkdir()
                script_under_test = script.replace('$(uname -s)', system).replace(
                    'prefix=/opt', 'prefix="$4/opt"').replace('*) prefix= ;;', '*) prefix="$4" ;;')
                self.assertIn('prefix="$4"', script_under_test)
                self.assertNotIn('prefix=/opt', script_under_test)
                # Simulate the Darwin find predicate on the coordinator.
                self.assertIn("! -acl", script_under_test)
                script_under_test = script_under_test.replace("! -acl", "! -name simulated-acl")
                def run(action, token="a" * 32, *, ok=True):
                    return subprocess.run(["/bin/sh", "-c", script_under_test, "lock",
                                           action, token, "{}", str(root)],
                                          check=ok, capture_output=True, text=True)
                with self.subTest(system=system):
                    self.assertEqual(run("inspect").stdout.strip(), "null")
                    self.assertEqual(list(root.iterdir()), [])
                    run("acquire")
                    prefix = root / "opt" if system == "Darwin" else root
                    base = prefix / "srv/build/lurker/protected/lab"
                    self.assertEqual((base / "active").stat().st_mode & 0o777, 0o700)
                    self.assertEqual(run("inspect").stdout.strip(), "{}")
                    if system == "Darwin":
                        saved = script_under_test
                        for name in ("srv", "active", "owner.json", "token"):
                            script_under_test = saved.replace("simulated-acl", name)
                            self.assertNotEqual(run("inspect", ok=False).returncode, 0)
                        script_under_test = saved
                    self.assertEqual(run("acquire", "b" * 32, ok=False).returncode, 73)
                    self.assertNotEqual(run("release", "b" * 32, ok=False).returncode, 0)
                    run("release")
                    self.assertFalse((base / "active").exists())
                    self.assertFalse((base.parent.parent / "workspace").exists())
                    base.parent.chmod(0o775)
                    self.assertEqual(run("acquire", ok=False).returncode, 73)
                    base.parent.chmod(0o755)
                    base.rmdir()
                    base.symlink_to(root)
                    self.assertEqual(run("acquire", ok=False).returncode, 73)
                    self.assertFalse((root / "active").exists())

    def test_resume_requires_identical_lock_ownership(self):
        host = load_site(Path(__file__).resolve().parents[2] / "tests/fixtures/local-site.toml").hosts["debian"]
        identity = Identity("debian", "Linux", "x86_64", "6.12", "debian", "13", 1001,
                            "/home/tester", "machine-1", "boot-1", "/usr/bin/sudo")
        transport = SSH(host)
        lock = HostLock(transport, identity, "a" * 32, "setup-1")
        with patch.object(transport, "run") as run:
            def response(argv):
                record = json.loads(argv[-1])
                record["boot"] = "other-boot"
                return subprocess.CompletedProcess([], 0, json.dumps(record).encode(), b"")
            run.side_effect = response
            with self.assertRaisesRegex(RuntimeError, "different boot"):
                lock.acquire()


if __name__ == "__main__":
    unittest.main()
