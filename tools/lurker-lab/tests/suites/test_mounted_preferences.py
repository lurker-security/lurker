import os
from pathlib import Path
import platform
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_preferences import PreferencesInventoryFailure, SENTINEL_BYTES, run_preferences_phase
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY, PayloadDirectory


@unittest.skipIf(os.geteuid() == 0, "mounted workload requires a login user")
class PreferencesWorkloadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = str(Path(temporary.name).resolve())
        self.directory = Path(self.path) / PAYLOAD_DIRECTORY
        self.mount = {"mountpoint": self.path, "system": platform.system(),
                      "root": mount_root_metadata(os.stat(self.path)), "readonly": False}
        self.enterContext(patch("lurker_lab.suites.storage.mounted_identity.mounted_identity", return_value=self.mount))
        self.enterContext(patch.object(MountGuard, "check_descriptor",
                                      side_effect=lambda fd, writable=False: mount_root_metadata(os.fstat(fd))))

    def phase(self, phase):
        with MountGuard(self.path, self.mount, os.getuid()) as guard:
            return run_preferences_phase(guard, phase)

    def test_reopens_keep_new_value_and_sentinel_without_temporary_files(self):
        initial = self.phase("first")
        self.assertEqual((self.directory / "preferences").read_bytes(), b"first")
        second = self.phase("second")
        last = self.phase("verify")
        self.assertEqual(second, last | {"file_synced": True, "parent_synced": True})
        self.assertEqual(initial["sentinel_sha256"], last["sentinel_sha256"])
        self.assertEqual((self.directory / "preferences").read_bytes(), b"second")
        self.assertEqual((self.directory / "unrelated").read_bytes(), SENTINEL_BYTES)
        self.assertEqual({entry.name for entry in self.directory.iterdir()}, {"preferences", "unrelated"})

    def test_sync_order_is_temporary_file_rename_then_parent(self):
        self.phase("first")
        calls = []
        fsync, replace = os.fsync, os.replace

        def record_sync(descriptor):
            calls.append("directory-sync" if os.path.samestat(os.fstat(descriptor), self.directory.stat())
                         else "file-sync")
            fsync(descriptor)

        def record_replace(source, target, **options):
            calls.append("rename")
            replace(source, target, **options)

        with patch("os.fsync", side_effect=record_sync), patch("os.replace", side_effect=record_replace):
            self.phase("second")
        self.assertEqual(calls, ["file-sync", "rename", "directory-sync"])

    def test_changed_sentinel_stops_replacement(self):
        self.phase("first")
        (self.directory / "unrelated").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differ from the fixed workload"):
            self.phase("second")
        self.assertEqual((self.directory / "preferences").read_bytes(), b"first")
        self.assertFalse((self.directory / "preferences.tmp").exists())

    def test_empty_listing_remains_a_failure_when_named_files_can_still_be_read(self):
        initial = self.phase("first")
        with patch.object(PayloadDirectory, "names", return_value=set()):
            with self.assertRaises(PreferencesInventoryFailure) as failure:
                self.phase("second")
        self.assertEqual(failure.exception.named_reads, {
            "preferences": {"bytes": 5, "sha256": initial["preferences_sha256"], "matches": True},
            "unrelated": {"bytes": len(SENTINEL_BYTES), "sha256": initial["sentinel_sha256"], "matches": True},
        })
        self.assertEqual((self.directory / "preferences").read_bytes(), b"first")

    def test_mac_metadata_counts_only_sidecars_of_the_two_published_files(self):
        self.phase("first")
        for name in ("._preferences", "._unrelated"):
            (self.directory / name).write_bytes(b"\x00\x05\x16\x07native metadata")
        with patch.dict(self.mount, {"system": "Darwin"}), patch("platform.system", return_value="Darwin"):
            after = self.phase("second")
            self.assertEqual(after["entries"], 2)
            self.assertEqual(after["appledouble"], ["._preferences", "._unrelated"])
            self.assertEqual(self.phase("verify"), {key: value for key, value in after.items()
                                                   if key not in {"file_synced", "parent_synced"}})
            extra = self.directory / "._preferences.tmp"
            extra.write_bytes(b"\x00\x05\x16\x07")
            with self.assertRaisesRegex(ValueError, "preferences.tmp"):
                self.phase("verify")
            extra.unlink()
            (self.directory / "._preferences").write_bytes(b"unexpected plaintext")
            with self.assertRaisesRegex(ValueError, "Unexpected .*preferences"):
                self.phase("verify")
