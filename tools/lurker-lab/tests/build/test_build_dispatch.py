from dataclasses import asdict
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.build import dispatch
from lurker_lab.common.inventory import Host
from lurker_lab.common.ssh import Identity, RemoteError


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = Host("debian", "example", {"work_root": "/work"}, {}, 2, [], False)
        self.identity = Identity("debian", "Linux", "x86_64", "6", "debian", "12", 1001,
                                 "/home/user", "machine", "boot", "/usr/bin/sudo")
        self.plan = dict(schema=1, operation="build-example", hosts={"debian": asdict(self.host)},
                         tools=dict(sha256="tools", commit="abc", bytes=2), product=dict(sha256="bundle", bytes=3),
                         version="1.2.3", lockfile_sha256="abc", deadline="2099-01-01T00:00:00Z", controls=[], assets={})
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
            digest = {"tools.zip": "tools", "source.bundle": "bundle"}.get(path.name)
            return work + "/" + (digest or dispatch.sha256_file(path)) + path.suffix
        self.enterContext(patch.object(dispatch, "transfer_file", side_effect=send))

    def invoke(self):
        return dispatch.dispatch(self.root, self.plan, self.host, self.identity)

    def test_lost_launch_and_copy(self):
        self.remote.side_effect = [RemoteError("lost"), self.terminal, self.terminal]
        self.collect.side_effect = [RemoteError("lost copy"), None]
        self.assertEqual(self.invoke(), self.result)
        self.assertEqual([call.args[4] for call in self.remote.call_args_list],
                         ["launch", "observe-claim", "observe-claim"])
        self.lock.acquire.assert_called_once()
        self.assertEqual([call.args[0] for call in self.sleep.call_args_list], [30, 60])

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
