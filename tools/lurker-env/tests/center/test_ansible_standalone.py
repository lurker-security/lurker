"""Run the real, independent playbook offline against its example inventory."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml


def test_standalone_ssh_keeps_terminal_controls_out_of_module_json():
    playbook = Path(__file__).resolve().parents[2] / "src/ansible/packages.yml"
    (play,) = yaml.safe_load(playbook.read_text())
    assert play["vars"]["ansible_ssh_use_tty"] is False


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible extra is unavailable")
def test_standalone_lists_every_platform_without_env_or_a_site_file(tmp_path):
    root = Path(__file__).resolve().parents[2]
    config = tmp_path / "ansible.cfg"
    shutil.copyfile(root / "conf/ansible.cfg.example", config)
    inventory = tmp_path / "inventory.yml"
    shutil.copyfile(root / "conf/inventory.example.yml", inventory)
    shutil.copytree(root / "conf/group_vars", tmp_path / "group_vars")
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
        ["ansible-playbook", str(root / "src/ansible/packages.yml"), "--tags", "list"],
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
