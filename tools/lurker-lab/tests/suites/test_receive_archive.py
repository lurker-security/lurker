from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.common.ssh import RemoteError
from lurker_lab.suites.coordinator import receive_archive


class EvidenceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.transport = Mock()
        self.transport.host.ssh = "test"
        self.data = dict(manifest_sha256="manifest", bytes=3, sha256="stamp")
        self.response = SimpleNamespace(stdout=json_bytes(self.data))
        self.transport.python.return_value = self.response
        self.sleep = self.enterContext(patch("lurker_lab.suites.coordinator.time.sleep"))
        self.run = self.enterContext(patch("lurker_lab.suites.coordinator.subprocess.run"))

    def receive(self):
        return receive_archive(self.transport, "python", ["tools", "digest", "bundle", "archive", "manifest"],
                               self.folder, {"deadline": "2099-01-01T00:00:00Z"}, True)

    def test_recover_metadata_and_copy_without_worker_launch(self):
        self.transport.python.side_effect = [RemoteError("offline"), self.response, self.response]

        def copy(argv, stdout, **kwargs):
            interrupted = self.run.call_count == 1
            stdout.write(b"a" if interrupted else b"abc")
            return SimpleNamespace(returncode=255 if interrupted else 0)
        self.run.side_effect = copy
        self.assertEqual(self.receive(), self.data)
        self.assertEqual((self.folder / "partial-2.tar.gz").read_bytes(), b"a")
        self.assertEqual((self.folder / "transfer.tar.gz").read_bytes(), b"abc")
        self.assertEqual(read_json(self.folder / "progress.json")["attempts"], 3)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [30, 60])

    def test_changed_archive_stops_recovery(self):
        self.transport.python.side_effect = [self.response, SimpleNamespace(stdout=json_bytes(self.data | {"sha256": "other"}))]
        self.run.return_value.returncode = 255
        with self.assertRaisesRegex(ValueError, "changed"):
            self.receive()
        self.run.assert_called_once()
