"""Exercise named targets independently of the native platform matrix."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lurker_env.common.inventory import load_site, parse_site
from lurker_env.common.transport.ssh import SSH, inspect_hosts, parse_identity
from lurker_env.environment.cli import main


def site(**hosts):
    return parse_site(Path("/tmp/site.toml"), {
        "output_root": "/workspace", "defaults": {"output_root": "/remote"}, "hosts": hosts,
    })


def test_named_hosts_use_one_profile_but_keep_distinct_endpoints():
    selection = site(one={"platform": "debian", "ssh": "me@build", "port": 2222},
                     two={"platform": "debian", "ssh": "build", "port": 2223})
    one, two = selection.selected(["one", "two"])
    assert [host.id for host in selection.selected(["two", "one"])] == ["two", "one"]
    assert one.native().id == two.native().id == "debian"
    assert one.id == "one"
    with patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as run:
        SSH(one).run(["true"])
    args = run.call_args.args[0]
    assert args[-6:] == ["-l", "me", "-p", "2222", "build", "true"]
    assert "-oStrictHostKeyChecking=yes" in args
    probe = (b"system\tLinux\narch\tx86_64\nrelease\t6.1\nuid\t123\nhome\t/home/me\n"
             b"machine\tstable-id\nboot\tboot-id\nsudo\t/usr/bin/sudo\nsudo_uid\t0\nID\tdebian\n")
    assert parse_identity(one, probe).host_id == "debian"
    with patch.object(SSH, "shell", return_value=SimpleNamespace(stdout=probe)):
        _, errors = inspect_hosts([one, two])
    assert set(errors) == {"one", "two"}
    assert "duplicate native machine" in errors["one"]


def test_empty_inventory_and_invalid_selections_cannot_dispatch():
    with pytest.raises(ValueError):
        site().selected()
    targets = site(debian={"ssh": "::1"})
    for names in ([], ["debian", "debian"], ["other"]):
        with pytest.raises(ValueError):
            targets.selected(names)


@pytest.mark.parametrize("row", [
    {"ssh": "-oProxyCommand=bad"}, {"ssh": "a@-bad"}, {"ssh": "::1%bad"},
    {"ssh": "test", "user": "-bad"}, {"ssh": "host", "port": 65536}, {"ssh": "host", "port": True},
    {"ssh": "user@host", "user": "other"}, {"ssh": "ok", "platform": "unknown"},
    {"ssh": "ok", "platform": "macos", "allow_reboot": True},
])
def test_unsafe_input_is_rejected_before_use(row):
    with pytest.raises(ValueError):
        site(debian=row)


def test_duplicate_alias_and_unsafe_id_are_rejected():
    with pytest.raises(ValueError, match="duplicate SSH"):
        site(debian={"ssh": "one@Host"}, ubuntu={"ssh": "host"})
    for name in ("../host", "bad name", "coordinator", "bad.name"):
        with pytest.raises(ValueError):
            site(**{name: {"platform": "debian", "ssh": "host"}})


def test_cli_accepts_more_than_one_host_and_keeps_named_check_results(tmp_path):
    path = tmp_path / "site.toml"
    path.write_text(f'''output_root = "{tmp_path}/out"
[defaults]
output_root = "/workspace"
[hosts.node1]
platform = "ubuntu"
ssh = "first"
[hosts.node2]
platform = "ubuntu"
ssh = "second"
[hosts.debian]
ssh = "other"
''')
    assert list(load_site(path).hosts) == ["node1", "node2", "debian"]
    with patch("lurker_env.environment.cli.inspect_hosts", return_value=({}, {})) as check, \
         patch("lurker_env.environment.cli.inspect", return_value=0):
        assert main(["doctor", "--config", str(path), "--host", "node2", "--host", "node1"]) == 0
        assert [host.id for host in check.call_args.args[0]] == ["node2", "node1"]
