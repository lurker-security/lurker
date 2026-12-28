import os
from unittest.mock import patch

import pytest
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.suites.control import request_action
from lurker_test_suites.driver import capacity, checked_plan, execution_site, spawn
from lurker_test_suites.history import Run, registry
from lurker_test_suites.site import edit_host


def test_independent_driver_collects_an_unstarted_abort(lab, run, monkeypatch, tmp_path):
    # No external program, including ssh, can be resolved in the child.
    monkeypatch.setenv("PATH", str(tmp_path))
    plan = checked_plan(run)
    for host in plan["hosts"]:
        request_action(run.launch, plan, host, "abort")
    process = spawn(lab, run)
    assert os.getsid(process.pid) == process.pid
    with pytest.raises(BlockingIOError):
        spawn(lab, run)
    assert process.wait(timeout=30) == 0, (run.directory / "coordinator.log").read_text()
    reopened = Run(lab, run.id)
    assert not reopened.running()
    assert [j["status"] for j in reopened.jobs()] == ["aborted", "aborted"]
    assert reopened.detail("debian")["log"] == ["debian collection pending"]
    assert not list(lab.roots["package_root"].glob("*/.using-*"))


def test_capacity_does_not_hoard_partial_slots(lab, run):
    slots = registry(lab) / "slots"
    with collection_lock(slots / "1"):
        with (
            patch("lurker_test_suites.driver.time.sleep", side_effect=TimeoutError),
            pytest.raises(TimeoutError),
            capacity(lab, run, checked_plan(run)),
        ):
            pytest.fail("Must wait for two free slots")
        with collection_lock(slots / "0"):
            pass
    with (
        capacity(lab, run, checked_plan(run)),
        pytest.raises(ValueError, match="another coordinator"),
        collection_lock(slots / "0"),
    ):
        pytest.fail("Slot must be reserved")


def test_spawn_failure_and_host_change_do_not_lose_history(lab, run):
    changed = edit_host(lab, "edit", "ubuntu", {"ssh": "another"})
    with pytest.raises(ValueError, match="original host"):
        execution_site(changed, run)
    with patch("subprocess.Popen", side_effect=OSError("launch failed")), pytest.raises(OSError):
        spawn(lab, run)
    assert not run.running()
    assert run.jobs()[0]["message"] == "launch failed"
