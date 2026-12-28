from datetime import timedelta
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.abort import stop_worker
from lurker_lab.suites.control import (
    case_boundary,
    claim_dispatch,
    command,
    deliver_pause,
    host_stopping,
    pause_worker,
    request_action,
)


@pytest.fixture
def control(tmp_path):
    plan = {
        "round": "pilot-control",
        "schema": 3,
        "hosts": ["debian", "ubuntu"],
        "deadline": utc_text(utc_now() + timedelta(minutes=3)),
    }
    launch = private_directory(tmp_path / plan["round"] / "launch")
    job = private_directory(tmp_path / "remote" / plan["round"])
    req = {
        "round": job.name,
        "host": {"id": "debian"},
        "plan_sha256": sha256(json_bytes(plan)).hexdigest(),
        "token": "token",
        "identity": {"host_id": "debian"},
        "tools_sha256": "a" * 64,
        "python": "python",
        "tools_path": str(job / "tools.zip"),
    }
    atomic_json(job / "request.json", req)
    digest = sha256_file(job / "request.json")
    atomic_json(
        job / "claim.json",
        {
            "token": "token",
            "module": "lurker_lab.suites.worker",
            "tools_sha256": req["tools_sha256"],
            "request_sha256": digest,
        },
    )
    return SimpleNamespace(
        job=job,
        launch=launch,
        local=launch / "debian",
        plan=plan,
        req=req,
        args=(job, digest, req["tools_sha256"], req["plan_sha256"], "debian"),
        claim={"request_sha256": digest},
    )


def test_pause_holds_before_dispatch_and_serializes_with_resume(control):
    c = control
    pause = request_action(c.launch, c.plan, "debian", "pause")

    def resume(_):
        assert read_json(c.local / "held.json") == pause
        assert not (c.local / "launch-intent.json").exists()
        request_action(c.launch, c.plan, "debian", "resume")

    with patch("lurker_lab.suites.control.time.sleep", side_effect=resume):
        assert claim_dispatch(c.local, c.plan, c.claim)
    assert read_json(c.local / "launch-intent.json") == c.claim
    with pytest.raises(ValueError, match="second"):
        claim_dispatch(c.local, c.plan, c.claim)


def test_abort_one_queued_host_is_terminal_and_never_affects_another(control):
    c = control
    request_action(c.launch, c.plan, "debian", "abort")
    assert not claim_dispatch(c.local, c.plan, c.claim)
    assert host_stopping(c.launch, c.plan, "debian")
    assert not host_stopping(c.launch, c.plan, "ubuntu")
    with pytest.raises(ValueError, match="stopping"):
        request_action(c.launch, c.plan, "debian", "resume")
    with pytest.raises(ValueError, match="different"):
        command(c.launch, c.plan | {"deadline": "changed"}, "debian")
    with pytest.raises(ValueError):
        request_action(c.launch, c.plan, "../other", "abort")


def test_remote_worker_acknowledges_only_between_cases_and_keeps_deadline(control):
    c = control
    row = {"key": "debian/A01", "id": "A01"}
    progress = Mock()
    assert pause_worker(*c.args, 1, "pause")
    assert pause_worker(*c.args, 1, "pause")
    assert not case_boundary(c.job, c.req, {"id": "B06"}, c.plan["deadline"], progress)
    assert case_boundary(c.job, c.req, row, utc_text(utc_now() - timedelta(minutes=1)), progress)
    assert not case_boundary(c.job, c.req | {"token": "another"}, row, c.plan["deadline"], progress)

    def resume(_):
        progress.assert_called_once_with(row["key"], paused=1)
        assert pause_worker(*c.args, 2, "resume")

    with patch("lurker_lab.suites.control.time.sleep", side_effect=resume):
        assert not case_boundary(c.job, c.req, row, c.plan["deadline"], progress)
    assert not pause_worker(*c.args, 1, "pause")
    assert read_json(c.job / "pause.json")["action"] == "resume"
    with pytest.raises(ValueError, match="claim"):
        pause_worker(*c.args[:-1], "ubuntu", 3, "pause")
    assert pause_worker(*c.args, 3, "pause")
    with patch("lurker_lab.suites.control.time.sleep", side_effect=lambda _: stop_worker(*c.args)):
        assert case_boundary(c.job, c.req, row, c.plan["deadline"], progress)


def test_send_pause_requires_the_original_intent_and_acknowledgement(control):
    c = control
    request_action(c.launch, c.plan, "debian", "pause")
    transport = Mock()
    transport.host.id = "debian"
    envelope = c.claim | {"job_root": str(c.job)}
    atomic_json(c.local / "launch-intent.json", {"request_sha256": "changed"})
    with pytest.raises(ValueError, match="original launch"):
        deliver_pause(transport, c.req, envelope, c.local, c.plan)
    transport.python.assert_not_called()
    atomic_json(c.local / "launch-intent.json", c.claim)
    transport.python.side_effect = [SimpleNamespace(stdout=b"false"), SimpleNamespace(stdout=b"true")]
    for _ in range(3):
        deliver_pause(transport, c.req, envelope, c.local, c.plan)
    assert transport.python.call_count == 2
    assert read_json(c.local / "control-sent.json") == command(c.launch, c.plan, "debian")
