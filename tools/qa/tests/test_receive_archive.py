from hashlib import sha256
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.common.transport.ssh import RemoteCommandError, RemoteError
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

        self.plan = {"schema": 3, "round": "round-test", "deadline": "2099-01-01T00:00:00Z"}
        self.launch = self.folder / "launch"

    def receive(self):
        return receive_archive(self.transport, "python", ["tools", "digest", "bundle", "archive", "manifest"],
                               self.folder, self.plan, True, launch=self.launch)

    def test_stop_during_transfer_keeps_the_partial_copy_for_later_collection(self):
        self.launch.mkdir()
        marker = dict(schema=1, round=self.plan["round"], plan_sha256=sha256(json_bytes(self.plan)).hexdigest())
        (self.launch / "abort.json").write_bytes(json_bytes(marker))
        self.run.return_value.returncode = 255
        with self.assertRaisesRegex(RemoteCommandError, "collected again"):
            self.receive()
        self.assertTrue((self.folder / "partial-1.tar.gz").is_file())
        self.sleep.assert_not_called()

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


class CollectionErrorTests(unittest.TestCase):
    def test_unresolved_worker_is_not_a_product_failure_or_ssh_outage(self):
        from lurker_lab.suites.coordinator import collect_host
        from lurker_lab.suites.reports.publication import evidence_for
        from lurker_lab.common.records import atomic_json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host = SimpleNamespace(id="debian")
            plan = dict(schema=3, round="test", hosts=[host.id], plan=[dict(key="debian/S01", host=host.id)],
                        created="2026-01-01T00:00:00Z")
            frozen = dict(plan=plan, plan_sha256="a" * 64)
            for state, cause in ((dict(status="stopped"), "WORKER_STOPPED"),
                                 (dict(status="terminal", result={"status": "failed"}), "WORKER_ERROR"),
                                 (dict(status="unavailable", cause="COLLECTION_TIMEOUT"), "COLLECTION_TIMEOUT"),
                                 (dict(status="uncertain"), "DISPATCH_ERROR")):
                record = collect_host(root, frozen, host, None, state, wait=True)
                snapshot = dict(schema=1, round="test", revision=1, cutoff=plan["created"], inputs=[record],
                                plan_sha256=frozen["plan_sha256"])
                evidence, _ = evidence_for(root, frozen, snapshot)
                case, = evidence[0].cases
                self.assertEqual((case.status, case.reason), ("ERROR", cause))
            snapshot["inputs"] = [collect_host(root, frozen, host, None, dict(status="running"))]
            evidence, _ = evidence_for(root, frozen, snapshot)
            case, = evidence[0].cases
            self.assertEqual((case.status, case.reason), ("NOT RUN", "AWAITING_RECEIPT"))
            previous = dict(host="debian", transfer="verified", manifest_sha256="b" * 64, reason="ok")
            atomic_json(root / "collection/debian.json", previous)
            self.assertEqual(collect_host(root, frozen, host, None, state, wait=True), previous)
