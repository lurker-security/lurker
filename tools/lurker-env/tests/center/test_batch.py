import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from lurker_center.batch import FRESH_SECONDS, RunInputs
from lurker_env.common.transport.ssh import inspect_hosts


def test_concurrent_identity_checks_share_only_fresh_results_for_the_same_inventory(workspace, tmp_path):
    site = workspace.site()
    root = tmp_path / "group"
    inputs = RunInputs(root, site.sha256)
    calls = []

    class SameMachine:
        def __init__(self, host):
            self.host = host

        def shell(self, _):
            calls.append(self.host.id)
            raw = (
                b"system\tLinux\narch\tx86_64\nrelease\t6.1\nuid\t1001\nhome\t/home/dev\n"
                b"machine\tmachine-id:secret\nboot\tboot123\nsudo\t/usr/bin/sudo\nsudo_uid\t0\n"
                b"VERSION_ID\t13\nID\t"
            )
            return subprocess.CompletedProcess(
                [], 0, raw + (b"debian" if self.host.id == "first" else b"ubuntu")
            )

    def inspect(order):
        return inspect_hosts(site.selected(order), SameMachine, probe=inputs.probe)

    with ThreadPoolExecutor() as pool:
        outcomes = list(pool.map(inspect, [["first", "second"], ["second", "first"]]))
    assert sorted(calls) == ["first", "second"]
    for identities, errors in outcomes:
        assert set(identities) == {"first"}
        assert "unexpected native OS" in errors["second"]
        assert all("duplicate native machine" in errors[name] for name in site.hosts)
    for path in root.rglob("identity.json"):
        assert "machine-id:secret" not in path.read_text()
        assert path.stat().st_mode & 0o777 == 0o600
    with patch("lurker_center.batch.time.time", return_value=time.time() + FRESH_SECONDS + 1):
        inspect(["first"])
    RunInputs(root, "new").probe(site.hosts["first"], SameMachine)
    RunInputs(tmp_path / "other", site.sha256).probe(site.hosts["first"], SameMachine)
    assert calls.count("first") == 4


def test_setup_bundles_once_per_run_and_checks_each_link(tmp_path):
    import errno

    import pytest

    from lurker_env.common.source import bundle_source, git

    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git(
        repo,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@invalid",
        "commit",
        "--allow-empty",
        "-qm",
        "pinned",
    )
    commit = git(repo, "rev-parse", "HEAD")
    inputs = RunInputs(tmp_path / "batch", "revision")
    paths = [tmp_path / f"{name}.bundle" for name in ("a", "b", "c")]
    with patch("lurker_center.batch.bundle_source", wraps=bundle_source) as build:
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(lambda path: inputs.bundle(repo, commit, path), paths[:2]))
        assert paths[0].samefile(paths[1])
        with patch("lurker_center.batch.os.link", side_effect=OSError(errno.EXDEV, "cross-device link")):
            record = inputs.bundle(repo, commit, paths[2])
        assert record == results[0] == results[1]
        assert not paths[2].samefile(paths[0])
        assert git(repo, "bundle", "list-heads", str(paths[2])).startswith(commit)
        build.assert_called_once()
    paths[1].write_bytes(b"unexpected replacement")
    with pytest.raises(ValueError, match="source changed"):
        inputs.bundle(repo, commit, tmp_path / "latest.bundle")


def test_blocked_setup_never_packages_or_hides_the_host_error(workspace, tmp_path):
    from lurker_center.jobs import operation_root
    from lurker_center.runner import perform
    from lurker_env.common.records import read_json

    (tmp_path / "offline").touch()
    with patch("lurker_center.jobs.spawn", side_effect=OSError("simulate launch")):
        (attempt,) = workspace.submit("setup", ["second"])
    site = workspace.site()
    directory = workspace.state(site) / attempt["id"]
    job = workspace.jobs(site)[attempt["id"]]
    with patch("lurker_center.batch.bundle_source") as build:
        state, detail, _ = perform(site, job, directory)
        assert state == "blocked" and "fixture offline" in detail
        build.assert_not_called()
    root = operation_root(site, job)
    assert not (root / "source.bundle").exists()
    assert read_json(root / "results.json")["hosts"]["second"]["status"] == "blocked"
