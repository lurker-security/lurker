import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import wait_for

from lurker_center.jobs import Center, operation_root
from lurker_env.common.records import read_json
from lurker_env.common.source import git


@pytest.fixture
def setup_center(workspace, tmp_path, monkeypatch):
    fixtures = Path(__file__).parent
    monkeypatch.setenv("LURKER_TEST_SRC", str(fixtures.parents[1] / "src"))
    shutil.copyfile(fixtures / "fixture_transport.py", tmp_path / "fixture_transport.py")
    worker = tmp_path / "fixture-worker"
    worker.write_text(f"#!{sys.executable} -IB\n" + (fixtures / "fixture_worker.py").read_text())
    worker.chmod(0o700)
    for name in ("first", "second"):
        path = tmp_path / ("remote-" + name)
        path.mkdir(mode=0o700)
        workspace.update_host("edit", name, {"output_root": str(path)})
    workspace.path.write_text(workspace.path.read_text().replace("parallel_hosts = 1", "parallel_hosts = 2"))
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@invalid",
        "commit",
        "--allow-empty",
        "-qm",
        "fixture",
    )
    try:
        yield Center(workspace.path, repo=repo)
    finally:
        (tmp_path / "complete").touch()


def wait_for_worker(center, job):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        row = next(item for item in center.snapshot()["jobs"] if item["id"] == job["id"])
        if row["current"] == 2 and row["total"] == 4:
            return
        if row["finished_at"]:
            break
        time.sleep(0.1)
    raise AssertionError((row, center.logs(job["id"])["text"][-1300:]))


def test_setup_reaches_isolated_worker_and_controls_only_one_target(setup_center, tmp_path):
    center = setup_center
    first, second = center.submit("setup", "all")
    for row in (first, second):
        wait_for_worker(center, row)
    site = center.site()
    root_a, root_b = (operation_root(site, job) for job in (first, second))
    assert (root_a / "source.bundle").samefile(root_b / "source.bundle")
    assert sorted((tmp_path / "ssh.probes").read_text().splitlines()) == ["fixture-one", "fixture-two"]
    center.control(first["id"], "pause")
    wait_for(center, first["id"], "paused")
    assert not (tmp_path / "remote-second/environment" / second["id"] / "control.json").exists()
    center.control(second["id"], "abort")
    stopped = wait_for(center, second["id"], "aborted")
    assert not stopped["lock_retained"]
    center.control(first["id"], "resume")
    wait_for(center, first["id"], "running")
    (tmp_path / "complete").touch()
    wait_for(center, first["id"], "succeeded")
    log = center.logs(first["id"])["text"]
    assert "Fixture checking first" in log and "Fixture checking second" not in log
    assert "Fixture checking second" in center.logs(second["id"])["text"]
    assert read_json(root_a / "manifest.json")["source"]["commit"] == first["commit"]
