import asyncio
import json
from unittest.mock import patch

import pytest

from lurker_center.jobs import operation_root
from lurker_center.tui.app import CommandCenter
from lurker_center.tui.dialogs import Info
from lurker_env.common.records import atomic_json
from lurker_env.environment.cli import main


@pytest.fixture
def attempt(workspace):
    with patch("lurker_center.jobs.spawn", side_effect=OSError("fixture")):
        (job,) = workspace.submit("doctor", ["first"])
    path = operation_root(workspace.site(), job) / "results.json"
    checks = [
        {"section": "Host", "name": "SSH", "status": "ready"},
        {"section": "Packages", "name": "cmake", "status": "unchecked", "required": "installed"},
        {"section": "Packages", "name": "ninja", "status": "unchecked", "required": "installed"},
        {
            "section": "Host",
            "name": "git",
            "status": "incompatible",
            "required": ">= 2.4",
            "found": "\033[31m2.3\033[0m",
            "action": "Check the configured tool path.",
            "internal": "private field",
        },
    ]
    atomic_json(path, {"hosts": {"first": {"checks": checks}}})
    return job["id"], path


def test_status_only_expands_the_selected_report(workspace, attempt, capsys):
    identifier, _ = attempt
    assert "issues" not in workspace.snapshot()["jobs"][0]
    command = ["status", identifier, "--config", str(workspace.path)]
    assert main(command + ["--json"]) == 0
    (job,) = json.loads(capsys.readouterr().out)
    assert [issue["name"] for issue in job["issues"]] == ["git", "cmake", "ninja"]
    assert job["issues"][0]["found"] == "2.3"
    assert "internal" not in job["issues"][0]
    assert main(command) == 0
    output = capsys.readouterr().out
    assert "git  [incompatible]" in output and "Check the configured tool path." in output


def test_terminal_details_include_actions_without_rendering_markup(workspace, attempt):
    async def exercise():
        app = CommandCenter(workspace)
        async with app.run_test() as pilot:
            await pilot.press("i")
            assert isinstance(app.screen, Info)
            assert "Checks needing attention (1)" in app.screen.body
            assert "Unchecked (2)" in app.screen.body and "cmake, ninja" in app.screen.body
            assert app.screen.body.index("git") < app.screen.body.index("Job ID")
            assert "Check the configured tool path." in app.screen.body

    asyncio.run(exercise())


def test_reports_are_limited_to_the_attempt_and_fall_back_to_receipt_capabilities(workspace, attempt):
    identifier, path = attempt
    check = {"id": "space", "status": "blocked", "action": "Provide more space."}
    record = {"receipt": {"capabilities": [check]}}
    atomic_json(path, {"hosts": {"first": record}})
    (issue,) = workspace.issues(identifier)
    assert issue["name"] == "space" and issue["action"] == check["action"]
    atomic_json(path, {"hosts": {"second": record}})
    with pytest.raises(ValueError, match="selected host"):
        workspace.issues(identifier)
    atomic_json(path, {"hosts": {"first": {"checks": ["incomplete"]}}})
    with pytest.raises(ValueError, match="Malformed checklist"):
        workspace.issues(identifier)
    path.unlink()
    assert workspace.issues(identifier) == []
    path.symlink_to(workspace.path)
    with pytest.raises(OSError):
        workspace.issues(identifier)
