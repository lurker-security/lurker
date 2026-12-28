import json
from unittest.mock import patch

import pytest
from conftest import wait_for

from lurker_center.jobs import CHUNK, Center, operation_root
from lurker_env.environment.cli import main


def test_help_distinguishes_dashboard_jobs_from_foreground_commands(capsys):
    def help_for(*args):
        with pytest.raises(SystemExit) as result:
            main([*args, "--help"])
        assert result.value.code == 0
        return " ".join(capsys.readouterr().out.split())

    overview = help_for()
    assert "Lurker Env" in overview and "COMMAND" in overview
    assert "run" in overview and "foreground" in overview
    assert "install" in help_for("ansible")
    assert "all configured hosts" in help_for("apply")
    queued = help_for("run")
    assert "identity" in queued and "--host" in queued and "--all" in queued


def test_cli_runs_detached_and_can_control_one_host(workspace, tmp_path, capsys):
    (tmp_path / "hold").touch()
    (tmp_path / "offline").touch()
    config = ["--config", str(workspace.path)]

    def invoke(*args):
        assert main([*args, *config, "--json"]) == 0
        return json.loads(capsys.readouterr().out)

    assert not invoke("status")
    first, second = invoke("run", "doctor", "--host", "first", "--host", "second")
    assert invoke("pause", second["id"])[0]["status"] == "paused"
    assert invoke("abort", second["id"])[0]["status"] == "aborted"
    assert len(invoke("status")) == 2
    wait_for(workspace, first["id"], "blocked")
    assert main(["logs", first["id"], *config, "-f"]) == 0
    assert "fixture offline" in capsys.readouterr().out
    (retry,) = invoke("retry", first["id"])
    assert retry["attempt"] == 2
    wait_for(workspace, retry["id"], "blocked")
    assert main(["status", retry["id"], *config]) == 0
    assert retry["id"] in capsys.readouterr().out


def test_job_details_retain_original_ssh_endpoint_after_removal(workspace, capsys):
    workspace.update_host("edit", "first", {"ssh": "::1", "user": "dev", "port": 2222})
    with patch("lurker_center.jobs.spawn", side_effect=OSError("fixture")):
        (job,) = workspace.submit("doctor", ["first"])
    workspace.update_host("remove", "first")
    args = ["status", job["id"], "--config", str(workspace.path)]
    assert main(args) == 0
    output = capsys.readouterr().out
    assert "dev@[::1]:2222" in output and job["run_id"] in output
    assert main(args + ["--json"]) == 0
    (record,) = json.loads(capsys.readouterr().out)
    assert (record["ssh"], record["user"], record["port"]) == ("::1", "dev", 2222)


def test_cli_rejects_ambiguous_or_missing_targets(workspace):
    for targets in ([], ["--all", "--host", "first"]):
        with pytest.raises(SystemExit) as error:
            main(["run", "setup", *targets, "--config", str(workspace.path)])
        assert error.value.code == 64
    assert main(["run", "doctor", "--all", "--upgrade", "--config", str(workspace.path)]) == 64
    assert not workspace.snapshot()["jobs"]


def test_independent_checkout_requires_a_product_repo_only_for_setup(workspace):
    center = Center(workspace.path, repo=None)
    assert center.snapshot()["hosts"]
    with pytest.raises(ValueError, match="--repo"):
        center.submit("setup", ["first"])
    assert not center.snapshot()["jobs"]


def test_forward_log_pages_preserve_multibyte_characters(workspace):
    with patch("lurker_center.jobs.spawn", side_effect=OSError("launch failed")):
        (job,) = workspace.submit("doctor", ["first"])
    path = operation_root(workspace.site(), job) / "process.log"
    path.parent.mkdir(parents=True)
    text = "x" * (CHUNK - 1) + "💬" + "a" * CHUNK
    path.write_text(text)
    first = workspace.logs(job["id"], after=0)
    assert first["more"] and first["end"] == CHUNK - 1
    second = workspace.logs(job["id"], after=first["end"])
    third = workspace.logs(job["id"], after=second["end"])
    assert not third["more"]
    assert first["text"] + second["text"] + third["text"] == text
    with pytest.raises(ValueError):
        workspace.logs(job["id"], after=0, before=30)
