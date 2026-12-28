"""Run the real, independent playbook offline against an isolated inventory."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


def test_standalone_ssh_keeps_terminal_controls_out_of_module_json():
    playbook = Path(__file__).resolve().parents[1] / "playbooks/packages.yml"
    (play,) = yaml.safe_load(playbook.read_text())
    assert play["vars"]["ansible_ssh_use_tty"] is False


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible extra is unavailable")
def test_standalone_lists_every_platform_without_env_or_a_site_file(tmp_path):
    root = Path(__file__).resolve().parents[1]
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\ninventory = ./inventory/hosts.yml\n")
    inventory = tmp_path / "inventory/hosts.yml"
    inventory.parent.mkdir()
    targets = {p.stem: {"hosts": {p.stem + "-01": {}}} for p in (root / "inventory/group_vars").glob("*.yml")}
    inventory.write_text(yaml.safe_dump({"lurker": {"children": targets}}))
    shutil.copytree(root / "inventory/group_vars", inventory.parent / "group_vars")
    env = os.environ | {
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_HOME": str(tmp_path),
        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "local"),
        "ANSIBLE_NOCOWS": "1",
        "ANSIBLE_FORCE_COLOR": "0",
    }
    for key in ("ANSIBLE_CALLBACKS_ENABLED", "ANSIBLE_INVENTORY", "LURKER_ENV_CONTROL", "PYTHONPATH"):
        env.pop(key, None)
    result = subprocess.run(
        ["ansible-playbook", str(root / "playbooks/packages.yml"), "--tags", "list"],
        env=env,
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=45,
    )
    assert result.returncode == 0, result.stdout[:2000]
    groups = yaml.safe_load(inventory.read_text())["lurker"]["children"]
    assert len(groups) == 11
    for group in groups.values():
        for name in group["hosts"]:
            assert f"ok: [{name}]" in result.stdout
    assert result.stdout.count('"desktop_tests":') == len(groups)


def test_raw_bootstrap_prepares_private_directories_before_module_transfer(tmp_path):
    import shlex

    from jinja2 import Environment

    source = Path(__file__).resolve().parents[1] / "playbooks"
    tasks = yaml.safe_load((source / "tasks/bootstrap.yml").read_text())
    raw = [item["ansible.builtin.raw"] for item in tasks if "ansible.builtin.raw" in item]
    template = Environment()
    template.filters.update(quote=shlex.quote, ternary=lambda check, a, b: a if check else b)
    workspace = tmp_path / "test area"
    values = dict(lab_workspace=str(workspace), login_home=str(tmp_path), ansible_check_mode=False,
                  lookup=lambda kind, name: (source / "files" / name).read_text(),
                  lab_tmp=str(workspace / "tmp"), lab_tools=str(workspace / "tools"),
                  lab_cache=str(workspace / "cache"), lab_results=str(workspace / "results"),
                  ansible_remote_tmp=str(workspace / "tmp/ansible"))

    def run(script):
        return subprocess.run(["/bin/sh", "-c", template.from_string(script).render(values)],
                              env={"SUDO_UID": str(os.getuid()), "PATH": "/usr/bin:/bin"},
                              capture_output=True, text=True, check=True)

    run(raw[1])
    run(raw[2])
    assert (workspace / "tmp/ansible").stat().st_mode & 0o777 == 0o700
    assert not run(raw[2]).stdout
    (workspace / "tmp/ansible").rmdir()
    (workspace / "tmp/ansible").symlink_to(tmp_path)
    with pytest.raises(subprocess.CalledProcessError):
        run(raw[2])
