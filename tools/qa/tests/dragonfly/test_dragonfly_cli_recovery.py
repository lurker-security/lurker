"""Use only private directories. No product or terminal runs here."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.dragonfly.dragonfly_cli_recovery import finished_refusal


@unittest.skipIf(not os.getuid(), "Requires the test login user.")
class RefusalExitTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory())).resolve()
        operation, payload = work / "refuse-symlink", work / "payload"
        operation.mkdir(mode=0o700)
        payload.mkdir(mode=0o700)
        self.source = payload / "target"
        self.source.write_bytes(bytes(range(256)) * 528)
        self.source.chmod(0o600)
        self.link = payload / "link"
        self.link.symlink_to(self.source)
        info = self.source.lstat()
        guardian, child = dict(pid=41), dict(pid=42)
        record = dict(guardian=guardian, process=child, log=str(operation / "observed.log"),
                      argv=[""] * 7 + [str(i) for i in (info.st_dev, info.st_ino, info.st_size)])
        self.request = dict(terminal=record, uid=os.getuid(), work=str(work))
        self.exit = operation / "eventual.json"
        atomic_json(self.exit, dict(process=child, exit=1))
        atomic_json(operation / "intent.json", dict(argv=record["argv"], cwd=str(work)))
        atomic_json(operation / "result.json", dict(guardian=guardian, process=child, log=str(operation / "terminal.log")))
        atomic_json(operation / "child.json", child)
        atomic_json(operation / "guardian.json", guardian)
        self.probe = self.enterContext(patch("os.kill", side_effect=ProcessLookupError))

    def test_only_query_the_two_original_processes(self):
        self.assertEqual(finished_refusal(self.request)["exit"], 1)
        self.assertEqual([call.args for call in self.probe.call_args_list], [(41, 0), (42, 0)])

    def test_reused_pid_or_other_exit_blocks_recovery(self):
        self.probe.side_effect = [ProcessLookupError, None]
        with self.assertRaisesRegex(ValueError, "still in use"):
            finished_refusal(self.request)
        atomic_json(self.exit, dict(process=dict(pid=42), exit=0))
        with self.assertRaisesRegex(ValueError, "matching exit"):
            finished_refusal(self.request)

    def test_changed_bytes_or_link_block_recovery(self):
        self.source.write_bytes(bytes(135168))
        with self.assertRaisesRegex(ValueError, "original bytes"):
            finished_refusal(self.request)
        self.link.unlink()
        self.link.symlink_to("other")
        with self.assertRaisesRegex(ValueError, "link changed"):
            finished_refusal(self.request)
