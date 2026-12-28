from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_build.engine import coordinator, dispatch
from lurker_build.common import control
from lurker_build.common.records import read_json
from lurker_build.common.inventory import Host
from lurker_build.common.transport.ssh import Identity, RemoteCommandError, RemoteError, RemoteTimeout, SSH


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = Host("debian", "example", {"work_root": "/work", "build_root": "/build"}, {}, 2, [], False)
        self.identity = Identity("debian", "Linux", "x86_64", "6", "debian", "12", 1001,
                                 "/home/user", "machine", "boot", "/usr/bin/sudo")
        self.plan = dict(schema=1, worker_module=dispatch.MODULE, operation="build-example", hosts={"debian": asdict(self.host)},
                         tools=dict(sha256="tools", commit="abc", bytes=2), product=dict(sha256="bundle", bytes=3),
                         version="1.2.3", dependencies={}, targets={"debian": {"id": "debian", "release_pattern": "12"}}, lockfile_sha256="abc", deadline="2099-01-01T00:00:00Z", controls=[], assets={})
        self.result = dict(status="FAIL", operation="build-example", host="debian", lock_retained=False)
        self.terminal = dict(status="terminal", result=self.result)
        self.enterContext(patch.object(dispatch, "identify", return_value=self.identity))
        self.enterContext(patch.object(dispatch, "resolve", return_value={"python": "/bin/python"}))
        self.transport = self.enterContext(patch.object(dispatch, "SSH")).return_value
        self.transport.python.return_value.stdout = b"100000"
        self.lock = self.enterContext(patch.object(dispatch, "HostLock")).return_value
        self.sleep = self.enterContext(patch.object(dispatch.time, "sleep"))
        self.remote = self.enterContext(patch.object(dispatch, "remote_job"))
        self.collect = self.enterContext(patch.object(dispatch, "collect"))

        def send(transport, python, path, work):
            self.assertEqual(work, "/work/build-example")
            digest = {"tools.zip": "tools", "source.bundle": "bundle"}.get(path.name)
            return work + "/" + (digest or dispatch.sha256_file(path)) + path.suffix
        self.enterContext(patch.object(dispatch, "transfer_file", side_effect=send))

    def invoke(self):
        return dispatch.dispatch(self.root, self.plan, self.host, self.identity)

    def test_mismatched_stable_target_blocks_before_machine_lock(self):
        self.plan["targets"]["debian"]["release_pattern"] = "other"
        result = self.invoke()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("target profile", result["problem"])
        self.lock.acquire.assert_not_called()

    def test_ssh_upload_uses_only_remaining_seconds(self):
        ssh = SSH(self.host)
        ssh.deadline = 100
        with patch("lurker_build.common.transport.ssh.time.monotonic", return_value=98), \
                patch("lurker_build.common.transport.ssh.subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 2)) as run:
            with self.assertRaises(RemoteTimeout):
                ssh.run(["cat"], data=b"upload", timeout=300)
            self.assertEqual(run.call_args.kwargs["timeout"], 2)

    def test_collect_interrupted_upload_releases_only_the_original_lock(self):
        with patch.object(dispatch, "transfer_file", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.invoke()
        folder = self.root / "hosts/debian"
        self.plan = coordinator.assignment(folder, self.plan | {"output": "packages"}, True)
        self.lock.inspect.return_value = dict(operation="other", token="other")
        self.assertEqual(self.invoke()["status"], "BLOCKED")
        self.lock.release.assert_not_called()
        self.lock.inspect.return_value = read_json(folder / "request.json")
        result = self.invoke()
        self.assertEqual(result["status"], "ERROR")
        self.assertFalse(result["lock_retained"])
        self.lock.release.assert_called_once()
        self.remote.assert_not_called()

    def test_coordinator_rechecks_interrupted_upload_after_blocked_collection(self):
        with patch.object(dispatch, "transfer_file", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.invoke()
        site = SimpleNamespace(hosts={"debian": self.host}, parallel_hosts=1)
        plan = self.plan | {"output": str(self.root / "packages")}
        resolve = Mock(side_effect=[(None, "sudo temporarily unavailable"), (self.identity, None)])
        self.enterContext(patch.object(coordinator, "contacts", return_value=(["debian"], resolve)))
        self.lock.inspect.return_value = read_json(self.root / "hosts/debian/request.json")
        blocked = coordinator.coordinate(self.root, plan, site, collecting=True)
        self.assertEqual(blocked["debian"]["status"], "BLOCKED")
        self.assertTrue(blocked["debian"]["lock_retained"])
        recovered = coordinator.coordinate(self.root, plan, site, collecting=True)
        self.assertEqual(recovered["debian"]["status"], "ERROR")
        self.assertFalse(recovered["debian"]["lock_retained"])
        self.lock.release.assert_called_once()
        self.remote.assert_not_called()

    def test_late_collection_can_only_observe_the_existing_job(self):
        self.remote.side_effect = [KeyboardInterrupt(), self.terminal]
        with self.assertRaises(KeyboardInterrupt):
            self.invoke()
        self.plan["collect_until"] = "2099-01-01T00:05:00Z"
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual([call.args[4] for call in self.remote.call_args_list], ["launch", "observe-claim"])

    def test_collect_pre_move_assignment_never_sends_controls(self):
        self.remote.side_effect = [KeyboardInterrupt(), self.terminal]
        with self.assertRaises(KeyboardInterrupt):
            self.invoke()
        self.plan.pop("worker_module")
        self.plan["collect_until"] = "2099-01-01T00:05:00Z"
        control.deliver(self.root / "hosts/debian", {"sequence": 1, "action": "pause"})
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual(self.remote.call_args.args[4], "observe-claim")
        self.assertEqual(self.remote.call_args.args[-1], "lurker_lab.build.worker")

    def test_verified_publication_retires_only_private_scratch(self):
        self.result.update(status="PASS", package={"bytes": 10})
        self.remote.return_value = self.terminal
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual(self.transport.python.call_args.args[2], [
            "/work/build-example", "/build/build-example/work", "/build/build-example/output/evidence"])

    def test_progress_uses_existing_polls_and_only_reports_changes(self):
        running = dict(status="running", progress=dict(stage="b04", command="native-build-exit"))
        child = dict(status="running", progress=dict(stage="b04", command="build-cryfs", log="/cache/src/cryfs.log"))
        self.remote.side_effect = [running, running, RemoteError("lost"), running, child, self.terminal]
        with patch.object(dispatch, "notice") as notice:
            self.assertEqual(self.invoke(), self.result)
        messages = [call.args[1] for call in notice.call_args_list]
        self.assertEqual(len(messages), 6)
        self.assertIn("B04 native-build-exit", messages[1])
        self.assertTrue(messages[1].endswith("/work/b04/native-build-exit/native.log"))
        self.assertIn("SSH interrupted", messages[2])
        self.assertEqual(messages[1], messages[3])
        self.assertEqual(messages[4], "B04 build-cryfs  /cache/src/cryfs.log")

    def test_lost_launch_and_copy(self):
        self.remote.side_effect = [RemoteError("lost"), self.terminal, self.terminal]
        self.collect.side_effect = [RemoteError("lost copy"), None]
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual([call.args[4] for call in self.remote.call_args_list],
                         ["launch", "observe-claim", "observe-claim"])
        self.lock.acquire.assert_called_once()
        self.assertEqual(sum(call.args[0] for call in self.sleep.call_args_list), 90)

    def test_restart_after_uncertain_launch(self):
        self.remote.side_effect = [KeyboardInterrupt(), {"status": "absent"}, self.terminal]
        with self.assertRaises(KeyboardInterrupt):
            self.invoke()
        self.assertEqual(self.invoke()["status"], "ERROR")
        self.collect.side_effect = ValueError("bad log")
        result = self.invoke()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["collection_error"], "bad log")
        self.lock.acquire.assert_called_once()

    def test_storage_before_lock(self):
        self.transport.python.return_value.stdout = b"1"
        self.assertEqual(self.invoke()["status"], "BLOCKED")
        self.lock.acquire.assert_not_called()
        self.remote.assert_not_called()

    def test_lock_rejection_names_the_original_operation(self):
        self.lock.acquire.side_effect = RemoteCommandError("host is locked", 73)
        with patch.object(dispatch, "availability", return_value={"available": False,
                "problem": "Host lock held by operation setup-original (user ID 1300)."}):
            result = self.invoke()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("setup-original", result["problem"])
        self.remote.assert_not_called()

    def test_operator_request_survives_lost_reply_and_cannot_relaunch(self):
        folder = self.root / "hosts/debian"
        pause = {"sequence": 1, "action": "pause"}
        resume = {"sequence": 2, "action": "resume"}
        actions = []

        def respond(*args, **kwargs):
            action = args[4]
            actions.append(action)
            if len(actions) == 1:
                control.deliver(folder, pause)
                return {"status": "running"}
            if len(actions) == 2:
                self.assertEqual(json.loads(args[6]), pause)
                raise RemoteError("lost after delivery")
            if len(actions) == 3:
                self.assertEqual(json.loads(args[6]), pause)
                control.deliver(folder, resume)
                return {"status": "running", "ack": pause}
            if len(actions) == 4:
                self.assertEqual(json.loads(args[6]), resume)
                return {"status": "running", "ack": resume}
            return self.terminal

        self.remote.side_effect = respond
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual(actions, ["launch", "control", "control", "control", "observe-claim"])
        self.assertEqual(control.read(folder, control.ACK), resume)
        self.assertEqual(sum(call.args[0] for call in self.sleep.call_args_list), 35)
        self.lock.acquire.assert_called_once()

    def test_abort_before_transfer_releases_owned_lock_without_launch(self):
        folder = self.root / "hosts/debian"
        self.lock.acquire.side_effect = lambda: control.deliver(folder, {"sequence": 1, "action": "abort"})
        self.assertEqual(self.invoke()["status"], "ABORTED")
        self.lock.release.assert_called_once()
        self.remote.assert_not_called()
