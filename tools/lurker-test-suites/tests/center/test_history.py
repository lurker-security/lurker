import os
from hashlib import sha256
from pathlib import Path
from unittest.mock import PropertyMock, patch

import pytest
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json
from lurker_lab.suites.control import request_action
from lurker_lab.suites.coordinator import collect_round
from lurker_test_suites.history import LOG_LIMIT, Run, archive, log_tail, summarize


def test_persist_lifecycle_and_read_the_real_host_report(lab, run):
    assert [j["status"] for j in run.jobs()] == ["interrupted", "interrupted"]
    lease = run.acquire()
    try:
        assert Run(lab, run.id).running()
        with pytest.raises(BlockingIOError):
            run.acquire()
        assert run.jobs()[0]["status"] == "queued"
        plan = read_json(run.root / "round.json")
        local = run.launch / "debian"
        pause = request_action(run.launch, plan, "debian", "pause")
        assert run.jobs()[0]["status"] == "pausing"
        atomic_json(local / "held.json", pause)
        assert run.jobs()[0]["status"] == "paused"
        request_action(run.launch, plan, "debian", "resume")
        atomic_json(
            local / "progress.json", {"round": run.id, "host": "debian", "planned": 3, "completed": 1}
        )
        assert run.jobs()[0]["status"] == "running"
        request_action(run.launch, plan, "debian", "abort")
        assert [j["status"] for j in run.jobs()] == ["aborting", "queued"]
        with patch("lurker_lab.suites.coordinator.contacts") as contacts:
            contacts.return_value = (["ubuntu"], lambda *a, **kw: (None, "missing prerequisite"))
            result = collect_round(run.root, lab, wait=True)
        with pytest.raises(ValueError, match="different"):
            run.finish(result | {"round": "different"})
        run.finish(result)
    finally:
        os.close(lease)
    restored = Run(lab, run.id)
    assert not restored.running()
    with patch.object(
        Run, "request", new_callable=PropertyMock, side_effect=AssertionError("read all recipes")
    ):
        assert [j["status"] for j in restored.jobs()] == ["aborted", "incomplete"]
        detail = restored.detail("ubuntu")
    assert detail["selected"] == 1 and "recipes" not in detail
    assert detail["id"] == run.id + ".ubuntu"
    assert detail["counts"]["BLOCKED"] == 1
    assert detail["completed"] == 0 and detail["planned"] == 3
    assert Path(detail["report"]).is_file()
    assert {r["id"] for r in detail["cases"]} == {"S01", "B05", "B06"}
    with pytest.raises(ValueError, match="no retained"):
        restored.case_log("ubuntu", detail["cases"][0]["key"])
    with pytest.raises(ValueError, match="Unknown job"):
        restored.detail("other")


def test_logs_are_scoped_and_verified(lab, run):
    path = run.directory / "coordinator.log"
    path.write_text("debian running\nubuntu something private\ndebian text\x1b]title\n")
    assert log_tail(path, "debian") == ["debian running", "debian text�]title"]
    key = "debian/S01/example"
    data = f"{key}\nAssertion failed\n".encode()
    report = run.root / "reports/2/report"
    log = report / "hosts/debian/logs" / (sha256(key.encode()).hexdigest() + ".txt")
    atomic_bytes(log, data)
    atomic_bytes(report / "index.html", b"report")
    atomic_json(
        run.directory / "finished.json", {"revision": 2, "jobs": {k: {"status": "failed"} for k in lab.hosts}}
    )
    atomic_json(run.directory / "debian-cases.json", [{"key": key, "log": sha256(data).hexdigest()}])
    assert run.case_log("debian", key) == data.decode()
    with pytest.raises(ValueError):
        run.case_log("debian", "../../anything")
    log.write_bytes(b"changed")
    with pytest.raises(ValueError, match="differs"):
        run.case_log("debian", key)
    log.unlink()
    log.symlink_to(path)
    with pytest.raises(OSError):
        run.case_log("debian", key)


def test_round_ids_cannot_select_arbitrary_paths(lab):
    for identifier in ("../test", "pilot-abc", "round-20260101T000000Z-" + "b" * 32 + "/.."):
        with pytest.raises(ValueError):
            archive(lab, identifier)


def test_only_verified_terminal_outcomes_contribute_to_progress():
    rows = [
        {"id": "S01", "status": status, "receipt_sha256": receipt}
        for receipt in (None, "a" * 64)
        for status in ("PASS", "FAIL", "BLOCKED", "NOT APPLICABLE", "NOT RUN", "RUNNING", "ERROR")
    ]
    summary = {"verdict": "FAIL", "counts": {}, "cleanup": "clean"}
    _, detail = summarize(summary, rows, {}, "cutoff")
    assert detail["completed"] == 4


def test_quiet_host_keeps_a_bounded_log_when_peers_are_noisy(tmp_path):
    path = tmp_path / "coordinator.log"
    path.write_bytes(
        b"debian starting\n"
        + b"ubuntu active\n" * 12000
        + b"ubuntu details\rdebian not-a-message\n"
        + b"debian complete \xc2\xb7 verified\n"
    )
    assert log_tail(path, "debian") == ["debian starting", "debian complete · verified"]
    assert log_tail(path, "ubuntu") == ["ubuntu active"] * 249 + ["ubuntu details�debian not-a-message"]
    path.write_bytes(b"debian " + b"x" * (LOG_LIMIT * 3))
    assert log_tail(path, "debian") == ["debian " + "x" * (LOG_LIMIT - 7) + "…"]


def test_reject_a_summary_copied_from_another_round(run):
    atomic_json(run.directory / "finished.json", {"round": "different", "revision": 1, "jobs": {}})
    with pytest.raises(ValueError, match="another round"):
        run.jobs()
