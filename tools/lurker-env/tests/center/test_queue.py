import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import wait_for

from lurker_center.jobs import CHUNK, Center, operation_root


def test_history_orders_by_submission_then_selected_host_order(workspace):
    ticks = (f"2026-01-01T00:00:00.{tick:03d}+00:00" for tick in range(100))
    with (
        patch("lurker_center.jobs.now", side_effect=ticks),
        patch("lurker_center.jobs.spawn", side_effect=OSError("cannot launch")),
    ):
        previous = workspace.submit("doctor", "all")
        current = workspace.submit("doctor", ["second", "first"])
    assert current[0]["created_at"] == current[1]["created_at"]
    assert Center(workspace.path).snapshot()["jobs"] == current + previous


def test_queued_and_running_controls_work_after_clients_reopen(workspace, tmp_path):
    (tmp_path / "hold").touch()
    (tmp_path / "offline").touch()
    first, second = workspace.submit("doctor", "all")
    assert first["run_id"] == second["run_id"]
    assert (first["status"], second["status"]) == ("running", "queued")
    reopened = Center(workspace.path)
    assert reopened.control(second["id"], "pause")["status"] == "paused"
    assert reopened.control(first["id"], "pause")["status"] in {"paused", "pausing"}
    wait_for(workspace, first["id"], "paused")
    with pytest.raises(ValueError, match="active job"):
        workspace.update_host("remove", "first")
    assert reopened.control(first["id"], "abort")["status"] == "aborting"
    wait_for(workspace, first["id"], "aborted")
    assert reopened.control(second["id"], "resume")["status"] == "running"
    wait_for(workspace, second["id"], "blocked")
    assert "fixture offline on fixture-two" in workspace.logs(second["id"])["text"]
    assert "fixture-two" not in workspace.logs(first["id"])["text"]
    reopened.update_host("remove", "second")
    assert len(workspace.snapshot()["jobs"]) == 2


def test_detached_jobs_continue_when_submitter_exits_and_preserve_attempts(workspace, tmp_path):
    (tmp_path / "fail").touch()
    src = Path(__file__).resolve().parents[2] / "src"
    run = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-c",
            """
import sys, json
sys.path.insert(0,sys.argv[1])
from lurker_center.jobs import Center
print(json.dumps(Center(sys.argv[2]).submit("ansible", ["first"], upgrade=True)))
""",
            str(src),
            str(workspace.path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    (job,) = json.loads(run.stdout)
    failed = wait_for(workspace, job["id"], "blocked")
    assert "fixture failed package" in failed["detail"]
    assert "Installing packages on fixture-one" in workspace.logs(job["id"])["text"]
    (tmp_path / "fail").unlink()
    second = workspace.control(job["id"], "retry")
    assert second["id"] != job["id"] and second["retry_of"] == job["id"]
    assert second["attempt"] == 2 and second["upgrade"] is True
    wait_for(workspace, second["id"], "succeeded")
    assert "fixture failed package" not in workspace.logs(second["id"])["text"]
    assert workspace.snapshot()["jobs"][1] == failed
    with pytest.raises(ValueError, match="Cannot retry"):
        workspace.control(second["id"], "retry")


def test_failed_launch_and_stale_leases_never_replay_work(workspace, tmp_path):
    with patch("lurker_center.jobs.spawn", side_effect=OSError("no worker")):
        (failed,) = workspace.submit("doctor", ["first"])
        assert failed["status"] == "failed"
    with patch("lurker_center.jobs.spawn") as start:
        orphan = workspace.control(failed["id"], "retry")
        assert orphan["status"] == "running"
        assert wait_for(workspace, orphan["id"], "interrupted")["status"] == "interrupted"
        start.assert_called_once()
    assert not (tmp_path / "ssh.calls").exists()


def test_atomic_selection_busy_guard_and_queued_abort(workspace, tmp_path):
    (tmp_path / "hold").touch()
    (tmp_path / "offline").touch()
    for targets in ([], ["first", "absent"], ["first", "first"], "first"):
        with pytest.raises(ValueError):
            workspace.submit("doctor", targets)
    assert workspace.snapshot()["jobs"] == []

    def start(_):
        try:
            return workspace.submit("doctor", ["first"])[0]
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=3) as pool:
        (first,) = [job for job in pool.map(start, range(3)) if job]
    with pytest.raises(ValueError, match="active job"):
        workspace.submit("doctor", "all")
    (queued,) = workspace.submit("doctor", ["second"])
    assert workspace.control(queued["id"], "abort")["status"] == "aborted"
    wait_for(workspace, first["id"], "blocked")
    assert (tmp_path / "ssh.calls").read_text().splitlines() == ["fixture-one"]


def test_setup_revision_and_target_are_pinned(workspace, tmp_path):
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "test",
        ],
        check=True,
    )
    center = Center(workspace.path, repo=repo)
    with patch("lurker_center.jobs.spawn", side_effect=OSError("cannot launch")):
        (job,) = center.submit("setup", ["second"])
        assert (
            job["commit"]
            == subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        )
        workspace.update_host("edit", "second", {"ssh": "other"})
        with pytest.raises(ValueError, match="changed"):
            workspace.control(job["id"], "retry")


def test_log_offsets_never_read_another_file(workspace, tmp_path):
    with patch("lurker_center.jobs.spawn", side_effect=OSError("cannot launch")):
        (job,) = workspace.submit("doctor", ["first"])
    path = operation_root(workspace.site(), job) / "process.log"
    path.parent.mkdir(parents=True)
    text = "hello 🦊" * (CHUNK // 7)
    path.write_text(text)
    tail = workspace.logs(job["id"])
    head = workspace.logs(job["id"], before=tail["start"])
    assert head["text"] + tail["text"] == text
    with pytest.raises(ValueError):
        workspace.logs("../../site.toml")
    path.unlink()
    path.symlink_to(workspace.path)
    with pytest.raises(OSError):
        workspace.logs(job["id"])
