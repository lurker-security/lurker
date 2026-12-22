"""Check normal close of a verified OpenBSD VeraCrypt exchange file."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.openbsd import openbsd_veracrypt_recovery as recovery


class ExchangeRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target = Mock(identity=SimpleNamespace(sudo="/usr/local/bin/sudo"), owner={"uid": 23})
        self.target.lock.inspect.return_value = self.target.owner
        self.before, self.mounted = {"mounts": []}, {"mounts": ["test", "aux"]}
        self.session = dict(mapper_path="/dev/vnd1a", mountpoint="/tmp/aux")
        self.claim = dict(session=self.session, source="/job/image", point="/tmp/test", filesystem="exfat",
                          mounted=self.mounted)
        self.rows = [self.session]
        self.engine = "Volume: /job/image\nVirtual Device: /dev/vnd1c\nLurker Auxiliary Directory: /tmp/aux\n"
        self.commands = []

        def query(argv, **kw):
            self.commands.append(argv)
            if "session" in argv:
                return SimpleNamespace(stdout=json_bytes(self.rows))
            if "--list" in argv:
                return SimpleNamespace(stdout=self.engine.encode())
            if "unmount" in argv:
                self.rows = []
                return SimpleNamespace(returncode=0)
            self.fail("Unexpected command")

        self.target.transport.run.side_effect = query
        self.files = dict(gid=23, source_bytes=512 * 1024**2)
        self.proof = dict(filesystem=dict(filesystem="exfat"))
        self.run = self.enterContext(patch.object(recovery, "run", side_effect=[self.files, self.proof]))
        self.enterContext(patch.object(recovery, "atomic_json"))

    def close(self):
        self.target.output = recovery.Path("/job/proof")
        recovery.close_exchange(self.target, "/python", self.claim, lambda: self.mounted, self.before)

    def test_close_by_original_file_only(self):
        self.close()
        self.assertEqual([argv for argv in self.commands if "unmount" in argv],
                         [["/usr/local/bin/sudo", "-n", "--", recovery.CLI, "unmount", "--method", "veracrypt", "/job/image"]])
        self.assertEqual(self.run.call_args.args[-1]["provider"], "/dev/vnd1a")

    def test_other_provider_blocks_close(self):
        self.engine = self.engine.replace("vnd1c", "vnd2c")
        with self.assertRaisesRegex(ValueError, "engine"):
            self.close()
        self.assertFalse(any("unmount" in argv for argv in self.commands))

    def test_changed_session_or_mount_blocks_close(self):
        self.rows = []
        with self.assertRaisesRegex(ValueError, "mounts or session"):
            self.close()
        self.run.side_effect = [self.files]
        self.rows = [self.session]
        self.mounted = {"mounts": ["other"]}
        with self.assertRaisesRegex(ValueError, "mounts or session"):
            self.close()
        self.assertFalse(any("unmount" in argv for argv in self.commands))

    def test_another_owner_or_filesystem_blocks_close(self):
        for owner, filesystem in (({}, "exfat"), (self.target.owner, "ntfs")):
            self.run.side_effect = [self.files, {"filesystem": {"filesystem": filesystem}}]
            self.target.lock.inspect.return_value = owner
            with self.assertRaisesRegex(ValueError, "owner changed"):
                self.close()
        self.assertFalse(any("unmount" in argv for argv in self.commands))
