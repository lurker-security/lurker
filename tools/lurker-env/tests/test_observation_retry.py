import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from lurker_env.common.records import atomic_json, json_bytes
from lurker_env.common.transport.ssh import RemoteCommandError, RemoteError, RemoteTimeout
from lurker_env.environment.cli import run_host


class ObservationRetryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.local = self.root / "hosts/archlinux"
        self.local.mkdir(parents=True, mode=0o700)
        self.request = {"identity": {"boot": "same-boot"}, "python": "/usr/bin/python3",
                        "tools_path": "/worker/tools.zip", "tools_sha256": "a" * 64}
        atomic_json(self.local / "request.json", self.request)
        self.host = SimpleNamespace(id="archlinux", resolved_roots=lambda home: {
            "setup_root": "/worker/environment", "work_root": "/worker/work"})
        self.identity = SimpleNamespace(home="/home/operator", record=lambda: self.request["identity"])
        self.transport = SimpleNamespace(host=self.host)
        self.now = 0
        self.sleeps = []
        self.enterContext(patch("lurker_env.environment.cli.SSH", return_value=self.transport))
        self.lock = self.enterContext(patch("lurker_env.environment.cli.HostLock"))
        self.transfer = self.enterContext(patch("lurker_env.environment.cli.transfer_file"))
        self.enterContext(patch("lurker_env.environment.cli.time.monotonic", side_effect=lambda: self.now))
        self.enterContext(patch("lurker_env.environment.cli.time.sleep", side_effect=self.sleep))
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.receipt = {"status": "ready"}
        self.terminal = {"status": "terminal", "result": {
            "status": "ready", "receipt": self.receipt,
            "receipt_sha256": hashlib.sha256(json_bytes(self.receipt)).hexdigest()}}

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def run_host(self, remote):
        with patch("lurker_env.environment.cli.remote_job", side_effect=remote) as calls:
            record = run_host(None, self.host, self.identity, {}, self.root, {"operation": "original"})
        self.lock.assert_not_called()
        self.transfer.assert_not_called()
        for call in calls.call_args_list:
            self.assertEqual(call.args, (self.transport, "/usr/bin/python3", "/worker/tools.zip",
                                         "a" * 64, "observe", "/worker/environment/original"))
        self.assertEqual(json.loads((self.local / "request.json").read_text()), self.request)
        self.assertEqual(json.loads((self.local / "result.json").read_text()), record)
        return record, calls

    def test_lost_connections_collect_the_original_worker_without_launching_again(self):
        responses = [RemoteError("remote exit 255: server not responding"), {"status": "running"},
                     RemoteTimeout("SSH request timed out"), self.terminal]
        record, calls = self.run_host(responses)
        self.assertEqual(record["status"], "ready")
        self.assertEqual(calls.call_count, 4)
        self.assertEqual(json.loads((self.local / "receipt.json").read_text()), self.receipt)
        self.assertEqual(self.sleeps, [5, 10, 5])
        self.assertIn("worker state unknown", self.errors.getvalue())
        self.assertIn("retry 1", self.errors.getvalue())

    def test_continuous_loss_is_bounded_and_preserves_the_lock(self):
        def timeout(*args, **kwargs):
            self.now += kwargs["timeout"]
            raise RemoteTimeout("SSH request timed out")

        record, calls = self.run_host(timeout)
        self.assertEqual(record["status"], "blocked")
        self.assertTrue(record["lock_retained"])
        self.assertIn("180 seconds", record["reason"])
        self.assertIn("SSH request timed out", record["reason"])
        self.assertEqual(self.now, 240)  # First request, then the three-minute recovery period.
        self.assertEqual(self.sleeps, [5, 10, 20])
        self.assertEqual([call.kwargs["timeout"] for call in calls.call_args_list], [60, 60, 60, 25])

    def test_immediate_disconnects_cannot_retry_forever(self):
        def disconnected(*args, **kwargs):
            raise RemoteError("Connection refused")

        record, _ = self.run_host(disconnected)
        self.assertEqual(record["status"], "blocked")
        self.assertTrue(record["lock_retained"])
        self.assertEqual(self.now, 180)
        self.assertEqual(self.sleeps[-1], 5)

    def test_remote_command_failure_is_not_retried(self):
        record, calls = self.run_host([RemoteCommandError("worker rejected request", 1)])
        self.assertEqual(record["status"], "failed")
        self.assertTrue(record["lock_retained"])
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(self.sleeps, [])

    def test_invalid_observation_is_not_retried(self):
        record, calls = self.run_host([ValueError("tool digest mismatch")])
        self.assertEqual(record["status"], "blocked")
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(self.sleeps, [])


if __name__ == "__main__":
    unittest.main()
