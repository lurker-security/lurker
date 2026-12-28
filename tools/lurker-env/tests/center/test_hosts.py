import json
import tomllib
from concurrent.futures import ThreadPoolExecutor

import pytest

from lurker_center.workspace import Workspace
from lurker_env.environment.cli import main


def test_command_line_manages_empty_site_without_ssh_or_sample_targets(tmp_path, capsys):
    path = tmp_path / "site.toml"

    def invoke(*args):
        assert main(["hosts", "--config", str(path), *args]) == 0
        return json.loads(capsys.readouterr().out)

    assert invoke("list") == [] and not path.exists()
    (host,) = invoke("add", "builder", "--platform", "debian", "--ssh", "tester@debian", "--port", "2222")
    assert host["id"] == "builder" and host["user"] == "tester" and host["port"] == 2222
    assert path.stat().st_mode & 0o777 == 0o600
    assert invoke("edit", "builder", "--ssh", "other")[0]["user"] == "tester"
    assert invoke("edit", "builder", "--user", "developer")[0]["user"] == "developer"
    assert invoke("list")[0]["ssh"] == "other"
    assert invoke("edit", "builder", "--ssh", "alice@dev")[0]["user"] == "alice"
    (default,) = invoke("edit", "builder", "--user", "", "--clear-port")
    assert default["ssh"] == "dev" and not default["user"] and default["port"] is None
    assert not {"port", "user"} & tomllib.loads(path.read_text())["hosts"]["builder"].keys()
    with pytest.raises(SystemExit) as error:
        invoke("edit", "builder", "--port", "23", "--clear-port")
    assert error.value.code == 64
    assert invoke("remove", "builder") == []
    assert invoke("list") == []


def test_invalid_or_stale_edit_preserves_operator_settings(tmp_path):
    path = tmp_path / "site.toml"
    path.write_text("""# Site settings
output_root = "./work"
[hosts.ubuntu]
ssh = "original"
output_root = "/private"
allow_reboot = true
[hosts.ubuntu.tools]
git = "/bin/git"
""")
    workspace = Workspace(path)
    old = workspace.site()
    workspace.update_host("edit", "ubuntu", {"user": "dev"}, expected=old.sha256)
    saved = path.read_text()
    assert saved.startswith("# Site settings")
    assert tomllib.loads(saved)["hosts"]["ubuntu"]["tools"] == {"git": "/bin/git"}
    for action, name, fields in [
        ("edit", "ubuntu", {"port": 0}),
        ("add", "other", {"ssh": "other"}),
        ("add", "ubuntu", {}),
        ("add", "macos", {"ssh": "original"}),
        ("edit", "ubuntu", {"allow_reboot": False}),
        ("remove", "missing", {}),
        ("add", "../other", {"ssh": "elsewhere", "platform": "ubuntu"}),
    ]:
        with pytest.raises(ValueError):
            workspace.update_host(action, name, fields)
    with pytest.raises(ValueError, match="Inventory changed"):
        workspace.update_host("remove", "ubuntu", expected=old.sha256)
    assert path.read_text() == saved


def test_concurrent_clients_cannot_lose_host_edits(tmp_path):
    path = tmp_path / "site.toml"

    def add(i):
        Workspace(path).update_host("add", f"host{i}", {"platform": "macos", "ssh": f"mac{i}"})

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(add, range(10)))
    hosts = Workspace(path).hosts()
    assert len(hosts) == 10
    assert all(host["output_root"].startswith("/opt/") for host in hosts)


def test_symlink_is_never_replaced(tmp_path):
    link = tmp_path / "site.toml"
    link.symlink_to(tmp_path / "target")
    with pytest.raises(ValueError, match="symbolic link"):
        Workspace(link).update_host("add", "debian", {"ssh": "host"})
    assert link.is_symlink()
