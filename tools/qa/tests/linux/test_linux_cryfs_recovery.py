"""Check Linux CryFS recovery with private paths and simulated mount records."""

import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock

from lurker_lab.suites.directories.session_program import session_program
from lurker_lab.suites.linux.linux_cryfs_recovery import close_folder


@unittest.skipIf(os.getuid() == 0, "The recovery check requires a login account.")
class LinuxSessionRecovery(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source, point = root / "vault", root / "mount"
        source.mkdir(mode=0o700)
        point.mkdir(mode=0o700)
        self.request = dict(source=str(source), point=str(point), uid=os.getuid(), sha256="original", processes=[10, 11])
        self.row = f"11 99 0:11 / {point} rw - fuse.cryfs cryfs rw"

        def identity(path):
            return dict(device=path.stat().st_dev, inode=path.stat().st_ino)

        self.session = dict(backend="cryfs", source=str(source), mountpoint=str(point), readonly=False,
                            source_identity=identity(source), mounted_directory=identity(point),
                            mount_identity=self.row, process=dict(pid=10), supervisor=dict(pid=11))
        self.table = Mock()
        self.table.read_text.side_effect = [self.row, ""]
        self.cli = Mock()
        self.cli.resolve.return_value = self.cli
        self.cli.__str__ = Mock(return_value="/cli")
        self.cli.stat.return_value = SimpleNamespace(st_mode=0o100755, st_uid=0)
        self.command = Mock()
        self.sessions = Mock(side_effect=[[self.session], []])
        scope = {}
        exec(session_program(close_folder).split("print(json.dumps(close_folder(")[0], scope)
        scope.update(Path=lambda p: {"/proc/self/mountinfo": self.table, "/usr/lib/lurker/bin/lurker": self.cli}.get(p, Path(p)),
                     sha256_file=lambda cli: "original", case_sessions=self.sessions, subprocess=self.command)
        self.close = scope["close_folder"]

    def test_verified_session_closes_by_its_own_mountpoint(self):
        self.assertTrue(self.close(self.request)["closed"])
        self.assertEqual(self.command.run.call_args.args[0], ["/cli", "unmount", "--method", "cryfs", self.request["point"]])
        self.assertNotIn("XDG_RUNTIME_DIR", self.command.run.call_args.kwargs["env"])

    def test_replaced_mount_refuses_close(self):
        self.table.read_text.side_effect = [self.row.replace("11 99", "12 99")]
        with self.assertRaisesRegex(ValueError, "changed"):
            self.close(self.request)
        self.command.run.assert_not_called()

    def test_changed_supervisor_refuses_close(self):
        self.session["supervisor"]["pid"] = 42
        with self.assertRaisesRegex(ValueError, "changed"):
            self.close(self.request)
        self.command.run.assert_not_called()

    def test_remaining_mount_blocks_release(self):
        self.table.read_text.side_effect = [self.row, self.row]
        with self.assertRaisesRegex(ValueError, "remains"):
            self.close(self.request)
