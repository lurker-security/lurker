from pathlib import Path
from subprocess import CompletedProcess
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.records import atomic_json
from lurker_lab.environment.recovery import observe_recovery


class RecoveryTests(unittest.TestCase):
    def fixture(self, root, module="lurker_lab.environment.worker"):
        atomic_json(root / "claim.json", {"module": module, "token": "token", "request_sha256": "digest"})
        atomic_json(root / "terminal.json", {"status": "failed", "lock_retained": True})
        atomic_json(root / "worker.json", {"pid": 12345, "signature": "old worker"})

    def test_suite_workers_cannot_use_setup_lock_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root, "lurker_lab.suites.worker")
            self.assertFalse(observe_recovery(root, "digest", "token")["eligible"])

    def test_native_library_transaction_requires_explicit_successful_reconciliation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            atomic_json(root / "install-netbsd-fuse.json", {"status": "failed"})
            with patch("lurker_lab.environment.recovery.live_identity", return_value=False), \
                 patch("subprocess.run", return_value=CompletedProcess([], 0, "9 9 S sshd\n", "")), \
                 patch("lurker_lab.environment.netbsd_library_recovery.reconcile", return_value={"status": "ready"}) as reconcile:
                self.assertFalse(observe_recovery(root, "digest", "token")["eligible"])
                reconcile.assert_not_called()
                self.assertTrue(observe_recovery(root, "digest", "token", reconcile_resources=True)["eligible"])
                reconcile.return_value = {"status": "blocked"}
                self.assertFalse(observe_recovery(root, "digest", "token", reconcile_resources=True)["eligible"])

    def test_empty_native_process_inventory_cannot_release_a_retained_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            with patch("lurker_lab.environment.recovery.live_identity", return_value=False), \
                 patch("subprocess.run", return_value=CompletedProcess([], 0, "", "")):
                self.assertFalse(observe_recovery(root, "digest", "token")["eligible"])

    def test_unknown_gnupg_cleanup_cannot_release_the_machine_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            atomic_json(root / "gnupg-probe.json", {"observed": {"retained_keyring": str(root / "private/keyring"), "cleanup": False},
                                                  "agent": {"process": {"pid": 12346, "signature": "agent"}}})
            with patch("lurker_lab.environment.recovery.live_identity", return_value=False):
                record = observe_recovery(root, "digest", "token")
            self.assertFalse(record["eligible"])
            self.assertIn("reconciliation", record["reason"])

    def test_live_and_child_processes_retain_the_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            with patch("lurker_lab.environment.recovery.live_identity", return_value=True):
                self.assertFalse(observe_recovery(root, "digest", "token")["eligible"])
            for processes, eligible in (("12346 12345 S make\n", False), ("9 9 S dnf5\n", False), ("9 9 S sshd\n", True)):
                with self.subTest(processes=processes), \
                     patch("lurker_lab.environment.recovery.live_identity", return_value=False), \
                     patch("subprocess.run", return_value=CompletedProcess([], 0, processes, "")):
                    self.assertEqual(observe_recovery(root, "digest", "token")["eligible"], eligible)


if __name__ == "__main__":
    unittest.main()
