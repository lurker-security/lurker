import os
from pathlib import Path
import shutil
import socket
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.common.scratch import scratch_root
from lurker_lab.common.build_temporary import prepare_temporary, retire_temporary


class NativeTemporaryTests(unittest.TestCase):
    def allocate(self):
        result = prepare_temporary()
        self.addCleanup(shutil.rmtree, result["path"], ignore_errors=True)
        return result

    def test_each_worker_gets_a_short_private_directory_on_native_storage(self):
        first, second = self.allocate(), self.allocate()
        self.assertNotEqual(first["path"], second["path"])
        self.assertEqual(len(Path(first["path"]).name), 10)
        self.assertEqual(Path(first["path"]).parent, scratch_root())
        info = Path(first["path"]).lstat()
        self.assertEqual((info.st_uid, info.st_mode & 0o777), (os.getuid(), 0o700))
        self.assertEqual((first["device"], first["inode"]), (info.st_dev, info.st_ino))

    def test_configured_scratch_is_bound_to_the_original_private_parent(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        scratch = base / "scratch"
        scratch.mkdir(mode=0o700)
        record = prepare_temporary(scratch)
        self.assertEqual(Path(record["path"]).parent, scratch)
        self.assertFalse(retire_temporary(record, eligible=True)["clean"])
        self.assertFalse(retire_temporary(record, eligible=True, temp_root=base)["clean"])
        self.assertTrue(Path(record["path"]).is_dir())
        self.assertTrue(retire_temporary(record, eligible=True, temp_root=scratch)["clean"])
        self.assertFalse(Path(record["path"]).exists())
        alias = base / "alias"
        alias.symlink_to(scratch)
        with self.assertRaises(ValueError):
            prepare_temporary(alias)

    def test_a_long_round_path_does_not_overflow_a_source_test_unix_socket(self):
        parent = tempfile.TemporaryDirectory(prefix="native-round-")
        self.addCleanup(parent.cleanup)
        job = Path(parent.name) / "qualification" / ("pilot-" + "a" * 64) / "temporary"
        job.mkdir(parents=True)
        self.assertGreater(len(os.fsencode(job / "control.sock")), 104)
        result = self.allocate()
        fixture = Path(result["path"]) / ("source-test-" + "a" * 32)
        fixture.mkdir(mode=0o700)
        endpoint = fixture / "control.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(endpoint))
            server.listen(1)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(endpoint))
                connected, _ = server.accept()
                with connected:
                    client.sendall(b"native socket works")
                    self.assertEqual(connected.recv(64), b"native socket works")

    def test_closed_temporary_work_is_removed_without_following_an_internal_link(self):
        record = self.allocate()
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        sentinel = Path(external.name) / "unrelated"
        sentinel.write_bytes(b"keep")
        root = Path(record["path"])
        (root / "source-test-output").write_bytes(b"temporary compilation data")
        (root / "outside").symlink_to(external.name, target_is_directory=True)
        self.assertEqual(retire_temporary(record, eligible=True), {"schema": 1, "clean": True, "status": "removed"})
        self.assertFalse(root.exists())
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_live_resources_keep_the_original_temporary_directory(self):
        record = self.allocate()
        result = retire_temporary(record, eligible=False)
        self.assertFalse(result["clean"])
        self.assertTrue(Path(record["path"]).is_dir())

    def test_confirmed_reboot_accepts_only_the_original_temporary_filesystem(self):
        original = self.allocate()
        renumbered = original | {"device": original["device"] + 1}
        self.assertFalse(retire_temporary(renumbered, eligible=True)["clean"])
        foreign = renumbered | {"filesystem": os.statvfs(original["path"]).f_fsid + 1}
        self.assertFalse(retire_temporary(foreign, eligible=True, confirmed_reboot=True)["clean"])
        self.assertTrue(Path(original["path"]).is_dir())
        self.assertTrue(retire_temporary(renumbered, eligible=True, confirmed_reboot=True)["clean"])

    def test_removal_must_verify_absence_before_claiming_clean(self):
        record = self.allocate()
        with patch("lurker_lab.common.build_temporary.shutil.rmtree"):
            self.assertFalse(retire_temporary(record, eligible=True)["clean"])
        self.assertTrue(Path(record["path"]).is_dir())

    def test_replaced_directory_and_outside_path_cannot_be_removed(self):
        record = self.allocate()
        original = Path(record["path"])
        saved = original.with_name(original.name + "-saved")
        original.rename(saved)
        self.addCleanup(shutil.rmtree, saved)
        original.mkdir(mode=0o700)
        (original / "replacement").write_bytes(b"keep")
        self.assertFalse(retire_temporary(record, eligible=True)["clean"])
        self.assertEqual((original / "replacement").read_bytes(), b"keep")
        self.assertFalse(retire_temporary(record | {"path": str(saved)}, eligible=True)["clean"])
        self.assertTrue(saved.is_dir())
