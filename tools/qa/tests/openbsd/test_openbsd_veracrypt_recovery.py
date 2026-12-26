"""Check normal close of a verified OpenBSD VeraCrypt exchange file."""

import os
from pathlib import Path
import tempfile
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
        self.session = dict(mapper_path="/dev/vnd1a", mountpoint="/tmp/aux", source_path="/job/image", state="Mounted")
        self.claim = dict(session=self.session, source="/job/image", point="/tmp/test", filesystem="exfat",
                          mounted=self.mounted)
        self.rows = [self.session]
        self.engine = "Volume: /job/image\nVirtual Device: /dev/vnd1c\nLurker Auxiliary Directory: /tmp/aux\n"
        self.commands = []

        def query(argv, **kw):
            self.commands.append(argv)
            if "session" in argv:
                self.assertEqual(argv, [recovery.CLI, "session", "status", "/job/image", "--json", "--color=never"])
                if not self.rows:
                    return SimpleNamespace(stdout=b'', stderr=b'lurker: Target is untracked.\n', returncode=1)
                return SimpleNamespace(stdout=json_bytes(self.rows[0]), stderr=b'', returncode=0)
            if "--list" in argv:
                return SimpleNamespace(stdout=self.engine.encode())
            if "close" in argv:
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
        self.assertEqual([argv for argv in self.commands if "close" in argv],
                         [["/usr/local/bin/sudo", "-n", "--", recovery.CLI, "close", "--method", "veracrypt", "/job/image"]])
        self.assertEqual(self.run.call_args.args[-1]["provider"], "/dev/vnd1a")

    def test_hard_link_refusal_binds_both_mounts_and_the_ffs_identity(self):
        self.session["mountpoint"] = self.claim["point"]
        expected = dict(filesystem="ufs2", id="12345678:87654321")
        self.claim.update(terminal={"prompts": 0}, auxiliary="/tmp/aux", filesystem="ufs2", filesystem_id=expected)
        self.run.side_effect = [self.files, expected | {"id": "different"}]
        with self.assertRaisesRegex(ValueError, "owner changed"):
            self.close()
        self.assertFalse(any("close" in argv for argv in self.commands))
        self.run.side_effect = [self.files, expected]
        self.close()
        self.assertEqual(self.run.call_args.args[-1]["source"], "/dev/vnd1a")
        self.assertEqual(self.commands[-2][-1], "/job/image")

    @unittest.skipIf(os.getuid() == 0, "The original login must own both links.")
    def test_hard_link_requires_both_exits_and_the_original_alias(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        image = work / "image"
        with image.open("xb") as stream:
            stream.truncate(512 * 1024**2)
        image.chmod(0o600)
        alias = work / "duplicate-source"
        alias.hardlink_to(image)
        terminal = dict(log=str(work / "observed.log"), process={"pid": 2}, guardian={"pid": 3}, ended="01")
        request = dict(source=str(image), uid=os.getuid(), hashes={}, terminal=terminal)
        end = dict(schema=1, process=terminal["process"], exit=1, ended="02")
        receipt = work / "eventual.json"
        receipt.write_bytes(json_bytes(end))
        receipt.chmod(0o600)
        with patch("os.kill", side_effect=ProcessLookupError) as probe:
            self.assertEqual(recovery.check_files(request)["source_bytes"], image.stat().st_size)
            self.assertEqual(probe.call_count, 2)
            receipt.write_bytes(json_bytes(end | {"exit": 0}))
            with self.assertRaisesRegex(ValueError, "did not finish"):
                recovery.check_files(request)
            probe.side_effect = None
            with self.assertRaisesRegex(ValueError, "still in use"):
                recovery.check_files(request)
            alias.rename(work / "elsewhere")
            alias.touch()
            with self.assertRaisesRegex(ValueError, "hard link"):
                recovery.check_files(request)

    def test_other_provider_blocks_close(self):
        self.engine = self.engine.replace("vnd1c", "vnd2c")
        with self.assertRaisesRegex(ValueError, "engine"):
            self.close()
        self.assertFalse(any("close" in argv for argv in self.commands))

    def test_changed_session_or_mount_blocks_close(self):
        self.rows = []
        with self.assertRaisesRegex(ValueError, "mounts or session"):
            self.close()
        self.run.side_effect = [self.files]
        self.rows = [self.session]
        self.mounted = {"mounts": ["other"]}
        with self.assertRaisesRegex(ValueError, "mounts or session"):
            self.close()
        self.assertFalse(any("close" in argv for argv in self.commands))

    def test_another_owner_or_filesystem_blocks_close(self):
        for owner, filesystem in (({}, "exfat"), (self.target.owner, "ntfs")):
            self.run.side_effect = [self.files, {"filesystem": {"filesystem": filesystem}}]
            self.target.lock.inspect.return_value = owner
            with self.assertRaisesRegex(ValueError, "owner changed"):
                self.close()
        self.assertFalse(any("close" in argv for argv in self.commands))
