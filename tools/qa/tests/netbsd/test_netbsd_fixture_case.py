import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture, cgd_temporary_parent


class NetBSDStorageCaseTests(unittest.TestCase):
    def test_snapshot_parent_is_observed_without_creation_or_link_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "scratch"
            self.assertEqual(cgd_temporary_parent(parent), {"state": "absent"})
            parent.mkdir()
            parent.chmod(0o1777)
            self.assertEqual(cgd_temporary_parent(parent), dict(state="present", uid=os.getuid(),
                                                               mode=stat.S_IFDIR | 0o1777))
            link = parent.with_name("alias")
            link.symlink_to(parent)
            self.assertTrue(stat.S_ISLNK(cgd_temporary_parent(link)["mode"]))
            with patch.object(Path, "lstat", side_effect=PermissionError(13, "denied")):
                self.assertEqual(cgd_temporary_parent(parent), dict(state="unavailable", errno=13))

    def test_mount_observation_requires_original_closed_fixture(self):
        fixture = NetBSDStorageFixture.__new__(NetBSDStorageFixture)
        fixture.closed_metadata = False
        fixture.configured_close = False
        fixture.allow_reboot = False
        fixture.filesystem = "ffs"
        fixture.claim = {"mountpoint": "/private/mnt"}
        fixture.state = {"status": "closed", "sequence": 2}
        prefix = "lurker_lab.suites.netbsd.netbsd_fixture_case."
        with (patch(prefix + "open_mount_directory", return_value=33),
              patch(prefix + "os.close") as close):
            fixture.probe = SimpleNamespace(identity=lambda path, fd: {"mountpoint": path, "fd": fd})
            expected = fixture.request_extra("observe-open-write")["expected_mount"]
            self.assertEqual(expected, {"mountpoint": "/private/mnt", "fd": 33})
            close.assert_called_once_with(33)
        state = {"schema": 1, "status": "open", "next_phase": 0, "sequence": 3, "pending_action": None,
                 "ffs_id": "123:456", "current_chain": {"mount": expected}}
        fixture.validate_response("observe-open-write", {"claim": fixture.claim, "state": state})
        state["current_chain"]["mount"] = {"mountpoint": "/private/other"}
        with self.assertRaisesRegex(ValueError, "held caller descriptor"):
            fixture.validate_response("observe-open-write", {"claim": fixture.claim, "state": state})

    def test_ntfs_request_and_claim_must_match_each_other(self):
        fixture = NetBSDStorageFixture.__new__(NetBSDStorageFixture)
        fixture.closed_metadata = False
        fixture.configured_close = False
        fixture.allow_reboot = False
        fixture.filesystem, fixture.state = "ntfs", None
        self.assertEqual(fixture.request_extra("prepare"), {"filesystem": "ntfs"})
        state = {"schema": 1, "status": "prepared", "next_phase": 0, "sequence": 1, "pending_action": None,
                 "ffs_id": None, "current_chain": None}
        fixture.validate_response("prepare", {"claim": {"filesystem": "ntfs"}, "state": state})
        with self.assertRaisesRegex(ValueError, "original fixture"):
            fixture.validate_response("prepare", {"claim": {}, "state": state})

    def test_closed_metadata_fixture_cannot_observe_a_mount(self):
        fixture = NetBSDStorageFixture.__new__(NetBSDStorageFixture)
        fixture.closed_metadata = True
        fixture.filesystem = "ffs"
        self.assertEqual(fixture.request_extra("bind-source"), {})
        with self.assertRaisesRegex(ValueError, "closed fixture"):
            fixture.request_extra("observe-open-write")
