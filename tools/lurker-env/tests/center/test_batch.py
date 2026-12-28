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
