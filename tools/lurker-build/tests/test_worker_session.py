"""Exercise the SSH payload in a local isolated interpreter, with no native build or host access."""

import json
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

import lurker_build
from lurker_build.common import console, control
from lurker_build.common.log_collection import HostLogs
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.source import local_files, package_tools, worker_tools
from lurker_build.common.transport.jobs import remote_job
from lurker_build.engine.dispatch import MODULE

WORKER = """
from datetime import timedelta
from pathlib import Path
import sys
from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common.records import atomic_json
from lurker_build.common.transport.jobs import start_worker
from lurker_build.engine.stage import BuildStopped, Stage

def main():
    root = Path(sys.argv[2])
    start_worker(root)
    stage = Stage(root, 'B04', {'timeout_seconds': 18, 'assertions': []},
                  utc_text(utc_now() + timedelta(seconds=18)))
    try:
        stage.operation('test-compiler', [sys.executable, '-c', PROGRAM], root, {})
    except BuildStopped as error:
        atomic_json(root / 'terminal.json', {'status': error.status, 'retained': stage.retained})
        return 0
    raise AssertionError('expected operator cancellation')
"""

PROGRAM = """
from pathlib import Path
import time
print("Compiling token=masked", flush=True)
with Path('ticks').open('ab', buffering=0) as handle:
    while True:
        handle.write(b'.')
        time.sleep(0.025)
"""


class Local:
    @staticmethod
    def python(interpreter, code, args, timeout=10):
        return subprocess.run(
            [interpreter, "-ISB", "-c", code, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=timeout,
        )


class WorkerSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.job = self.temp / "worker"
        self.archive = self.temp / "tools.zip"
        sources = {name: sha256_file(path) for name, path in local_files(Path(lurker_build.__file__).parent)}
        del sources["engine/worker.py"]
        package_tools(self.archive, worker_tools({"files": sources}))
        with zipfile.ZipFile(self.archive, "a") as archive:
            archive.writestr("lurker_build/engine/worker.py", WORKER + f"\nPROGRAM = {PROGRAM!r}\n")
        self.tools_digest = sha256_file(self.archive)
        self.request = self.temp / "request.json"
        atomic_json(self.request, {"python": sys.executable, "token": "test"})
        self.digest = sha256_file(self.request)

    def remote(self, action, *args, digest=None):
        return remote_job(
            Local(),
            sys.executable,
            self.archive,
            self.tools_digest,
            action,
            self.job,
            *args,
            digest or self.digest,
            MODULE,
        )

    def wait_for(self, condition):
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.05)
        self.fail((self.job / "worker.log").read_text()[-1500:] or "Unacknowledged control")

    def cancel(self):
        if not (self.job / "terminal.json").exists():
            if (control.read(self.job) or {}).get("action") != "abort":
                control.deliver(self.job, {"sequence": 5, "action": "abort"})
            self.wait_for((self.job / "terminal.json").exists)

    def test_old_worker_claim_uses_its_original_archive_only_for_observation(self):
        legacy = self.temp / "old.zip"
        with zipfile.ZipFile(legacy, "w") as archive:
            for name in ("lurker_lab", "lurker_lab/common", "lurker_lab/common/transport"):
                archive.writestr(name + "/__init__.py", "")
            archive.writestr(
                "lurker_lab/common/transport/jobs.py",
                "def observe_claim(root, request_digest, tools_digest, module):\n"
                "    return {'module': module, 'request': request_digest}\n",
            )
        result = remote_job(
            Local(),
            sys.executable,
            legacy,
            sha256_file(legacy),
            "observe-claim",
            self.job,
            self.digest,
            "lurker_lab.build.worker",
        )
        self.assertEqual(result, {"module": "lurker_lab.build.worker", "request": self.digest})
        self.assertFalse(self.job.exists())

    def test_same_claim_after_lost_reply_with_live_logs_and_controls(self):
        self.remote("launch", self.request)
        self.addCleanup(self.cancel)
        ticks = self.job / "ticks"
        self.wait_for(ticks.exists)
        running = self.remote("observe-claim")
        self.assertEqual(running["progress"]["command"], "test-compiler")
        self.assertEqual(self.remote("launch", self.request)["worker"], running["worker"])
        pause = json.dumps({"sequence": 1, "action": "pause"})
        with self.assertRaises(subprocess.CalledProcessError):
            self.remote("control", pause, digest="0" * 64)
        self.assertFalse(control.read(self.job))
        # A lost reply can be repeated through a fresh SSH session.
        self.remote("control", pause)
        self.remote("control", pause)
        self.wait_for(lambda: self.remote("observe-claim")["ack"] == json.loads(pause))
        before = ticks.stat().st_size
        with console.operation(self.temp / "local", "Build", ["debian"], json_mode=True) as output:
            logs = HostLogs(output, "debian", Local(), sys.executable, self.job)
            logs.sync()
            folder = output.root / "hosts/debian"
            self.assertIn("Compiling token=[redacted]", (folder / "host.log").read_text())
            self.assertEqual(read_json(folder / "state.json")["detail"], "Build · test compiler")
            self.assertEqual(ticks.stat().st_size, before)
            self.remote("control", json.dumps({"sequence": 2, "action": "resume"}))
            self.wait_for(lambda: ticks.stat().st_size > before)
            self.remote("control", json.dumps({"sequence": 3, "action": "abort"}))
            self.wait_for((self.job / "terminal.json").exists)
            result = self.remote("observe-claim")
            self.assertEqual(result["result"], {"status": "ABORTED", "retained": []})
            logs.sync(final=True)
            self.assertNotIn("masked", (folder / "host.log").read_text())
            output.finish()
