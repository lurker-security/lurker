from pathlib import Path
from unittest.mock import patch
import json
import subprocess
import unittest

from lurker_lab.common.inventory import load_site
from lurker_lab.common.lock import HostLock
from lurker_lab.common.transport.ssh import Identity, SSH


class LockTests(unittest.TestCase):
    def test_resume_requires_identical_lock_ownership(self):
        host = load_site(Path(__file__).resolve().parents[3] / "common/examples/site.toml").hosts["debian"]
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
