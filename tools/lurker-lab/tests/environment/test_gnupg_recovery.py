from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.environment.gnupg_recovery import reconcile


class GnuPGRecoveryTests(unittest.TestCase):
    def test_owned_fixture_recovery_preserves_the_original_failed_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "gnupg-probe-owned"
            fixture.mkdir(mode=0o700)
            home = fixture / "keyring"
            home.mkdir(mode=0o700)
            original = root / "gnupg-probe.json"
            atomic_json(original, {"observed": {"retained_keyring": str(home), "path": "/native/gpg", "cleanup": False},
                                   "agent": {"home": str(home)}})
            digest = sha256_file(original)
            with patch("os.access", return_value=True), \
                 patch("lurker_lab.environment.gnupg_recovery.close_agent", return_value=True) as close, \
                 patch("lurker_lab.environment.gnupg_recovery.references", return_value=[]):
                record = reconcile(root)
                self.assertEqual(record["status"], "ready")
                self.assertFalse(fixture.exists())
                self.assertEqual(sha256_file(original), digest)
                self.assertEqual(reconcile(root), record)
                close.assert_called_once()

    def test_an_unregistered_external_keyring_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "operation"
            root.mkdir()
            home = parent / "foreign/keyring"
            home.mkdir(parents=True, mode=0o700)
            home.parent.chmod(0o700)
            atomic_json(root / "gnupg-probe.json", {"observed": {"retained_keyring": str(home), "path": "/native/gpg", "cleanup": False}})
            with patch("lurker_lab.environment.gnupg_recovery.close_agent") as close:
                self.assertEqual(reconcile(root)["status"], "blocked")
                close.assert_not_called()
                self.assertTrue(home.is_dir())


if __name__ == "__main__":
    unittest.main()
