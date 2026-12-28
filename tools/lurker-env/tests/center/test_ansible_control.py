"""Exercise the actual Ansible strategy and callback on a connection-free task."""

import fcntl
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from lurker_env.common.control import Gate


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible extra is unavailable")
@pytest.mark.parametrize(("action", "status"), [("run", 0), ("abort", 99), ("lost", 99)])
def test_playbook_waits_for_ack_before_running_a_task(tmp_path, action, status):
    root = Path(__file__).resolve().parents[2]
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nhost_key_checking = True\n")
    inventory = tmp_path / "hosts.yml"
    inventory.write_text("lurker: {children: {debian: {hosts: {debian-01: {}}}}}\n")
    shutil.copytree(root / "ansible/inventory/group_vars", tmp_path / "group_vars")
    gate = Gate(tmp_path)
    gate.send("pause", 1)
    env = os.environ | {
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_HOME": str(tmp_path),
        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "local"),
        "ANSIBLE_CALLBACKS_ENABLED": "lurker_control",
        "LURKER_ENV_CONTROL": str(tmp_path),
        "ANSIBLE_NOCOWS": "1",
    }
    with (tmp_path / "lease").open("w") as lease, (tmp_path / "output").open("w+") as log:
        fcntl.flock(lease, fcntl.LOCK_EX)
        process = subprocess.Popen(
            [
                "ansible-playbook",
                "-i",
                str(inventory),
                str(root / "ansible/playbooks/packages.yml"),
                "--tags",
                "list",
                "--limit",
                "debian",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 15
            while process.poll() is None and gate.acknowledged() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            paused = process.poll() is None and gate.acknowledged() == gate.intent()
            if action == "lost":
                fcntl.flock(lease, fcntl.LOCK_UN)
            else:
                gate.send(action, 2)
            result = process.wait(timeout=15)
            log.seek(0)
            output = log.read()
            assert paused, output[:2000]
            assert result == status, output[:2000]
            assert ("Env coordinator lost" in output) == (action == "lost")
            assert ('"manager": "apt"' in output) == (action == "run")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
