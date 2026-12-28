import os
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from lurker_env.common.control import Aborted, Gate
from lurker_env.common.records import atomic_json
from lurker_env.common.transport.jobs import birth_signature, manage_job
from lurker_env.environment.worker import CheckProgress


def test_pause_acknowledgement_requires_execution_and_abort_wakes_a_paused_worker(tmp_path):
    gate = Gate(tmp_path)
    gate.send("pause", 1)
    assert gate.acknowledged() is None
    with ThreadPoolExecutor() as pool:
        worker = pool.submit(CheckProgress, [], tmp_path, gate)
        deadline = time.monotonic() + 2
        while gate.acknowledged() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        paused = not worker.done() and gate.acknowledged() == gate.intent()
        gate.send("abort", 2)
        with pytest.raises(Aborted):
            worker.result(timeout=2)
    assert paused
    gate.send("run", 3)
    assert gate.intent()["action"] == "abort"


def test_delayed_controls_do_not_pause_a_resumed_job(tmp_path):
    gate = Gate(tmp_path)
    gate.send("pause", 1)
    with patch("lurker_env.common.control.time.sleep", side_effect=lambda _: gate.send("run", 2)):
        gate.checkpoint()
    gate.send("pause", 1)
    assert gate.acknowledged() == gate.intent() == {"sequence": 2, "action": "run"}


def test_remote_controls_require_the_matching_live_worker(tmp_path):
    claim = {"module": "lurker_env.environment.worker", "request_sha256": "input", "tools_sha256": "tools"}
    atomic_json(tmp_path / "claim.json", claim)
    atomic_json(tmp_path / "worker.json", {"pid": os.getpid(), "signature": birth_signature(os.getpid())})
    gate = Gate(tmp_path)
    for request, tools in (("other", "tools"), ("input", "other")):
        with pytest.raises(ValueError, match="claim"):
            manage_job(tmp_path, request, tools, "abort", 1)
    assert not gate.request.exists()
    state = manage_job(tmp_path, "input", "tools", "pause", 1)
    assert state["status"] == "running" and state["ack"] is None
    assert gate.intent()["action"] == "pause"
    atomic_json(tmp_path / "terminal.json", {"status": "ready"})
    assert manage_job(tmp_path, "input", "tools", "abort", 2)["status"] == "terminal"
    assert gate.intent()["action"] == "pause"


def test_coordinator_relays_controls_and_requires_matching_acknowledgement(tmp_path):
    import hashlib

    from lurker_env.common import console
    from lurker_env.common.records import json_bytes, read_json
    from lurker_env.environment.cli import observe_worker

    request = {"python": "python", "tools_path": "worker.zip", "tools_sha256": "digest", "managed": True}
    gate = Gate(tmp_path)
    gate.send("pause", 7)
    with console.operation(tmp_path / "setup", "Setup", ["alpha"], control=gate) as output:
        output.progress("alpha", "Checking versions", current=3)
        output.progress("beta", "Unrelated preflight")
        assert read_json(tmp_path / "progress.json")["current"] == 3
        with patch("lurker_env.environment.cli.remote_job") as call:
            call.return_value = {"status": "running", "ack": {"sequence": 6, "action": "run"}}
            observe_worker(None, request, "/assigned")
            assert call.call_args.args[4:] == (
                "manage",
                "/assigned",
                hashlib.sha256(json_bytes(request)).hexdigest(),
                "pause",
                "7",
            )
            assert not gate.acknowledged()
            call.return_value = {"status": "running", "ack": gate.intent()}
            observe_worker(None, request, "/assigned")
            assert gate.acknowledged() == gate.intent()
        output.record("alpha", {"status": "aborted"})
        output.finish()
    summary = (tmp_path / "setup/summary.log").read_text()
    assert "SETUP ABORTED" in summary and "LOG FILES" in summary
    log = (tmp_path / "setup/process.log").read_text()
    assert "Unrelated preflight" not in log and "LOG FILES" not in log
    assert "SETUP ABORTED" in log and "Checking versions" in log
