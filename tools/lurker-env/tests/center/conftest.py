"""Local transports for integration tests. No system SSH or managed hosts are used."""

import os
import sys
import time
from pathlib import Path

import pytest

from lurker_center.jobs import Center

SSH = r"""
import os
import pathlib
import shlex
import sys
import time

host = sys.argv[-2]
command = shlex.split(sys.argv[-1])
here = pathlib.Path(__file__).parent
with (here / "ssh.calls").open("a") as log:
    print(host, file=log)
if (here / "hold").exists():
    time.sleep(0.5)
if (here / "offline").exists():
    print("fixture offline on " + host, file=sys.stderr)
    sys.exit(255)
if "lurker-lab-lock" in command:
    action = command[command.index("lurker-lab-lock") + 1]
    if action == "acquire":
        print(command[-1])
    elif action == "inspect":
        print("null")
elif any("machine-id" in arg for arg in command):
    with (here / "ssh.probes").open("a") as log:
        print(host, file=log)
    print("system\tLinux\narch\tx86_64\nrelease\t6.1\nuid\t1001\nhome\t/home/dev\n"
          "machine\t" + host + "\nboot\tboot123\nsudo\t/usr/bin/sudo\nsudo_uid\t0\nID\tdebian\nVERSION_ID\t13")
elif (here / "fixture-worker").exists():
    from fixture_transport import respond
    respond(command, here)
else:
    print("unexpected fixture request", file=sys.stderr)
    sys.exit(1)
"""
ANSIBLE = """
import json, pathlib, sys
target = json.loads(pathlib.Path(sys.argv[2]).read_text())["lurker"]["children"]["debian"]["hosts"]["env_target"]
with pathlib.Path(__file__).with_name("ansible.calls").open("a") as actions:
    print(target["ansible_host"], file=actions)
print("TASK [Installing packages on " + target["ansible_host"] + "]")
if pathlib.Path(__file__).with_name("fail").exists():
    print('fatal: [env_target]: FAILED! => {"msg": "fixture failed package"}')
    sys.exit(2)
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    for name, source in [("ssh", SSH), ("ansible-playbook", ANSIBLE)]:
        script = tmp_path / name
        script.write_text(f"#!{sys.executable}\n" + source)
        script.chmod(0o700)
    monkeypatch.delenv("LURKER_LAB_SSH_CONFIG", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    inventory = tmp_path / "site.toml"
    (tmp_path / "ansible.cfg").write_text("[defaults]\nhost_key_checking = True\n")
    inventory.write_text(f'''output_root = "{tmp_path}/output"
parallel_hosts = 1
[defaults]
output_root = "/workspace"
[hosts.first]
platform = "debian"
ssh = "fixture-one"
[hosts.second]
platform = "debian"
ssh = "fixture-two"
''')
    # Setup admission can pin this fixture's checkout even outside the product tree.
    return Center(inventory, repo=Path(__file__).resolve().parents[2])


def wait_for(center, identifier, *statuses, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        row = next(job for job in center.snapshot()["jobs"] if job["id"] == identifier)
        if row["status"] in statuses:
            return row
        time.sleep(0.05)
    raise AssertionError((row, center.logs(identifier)["text"][-1500:]))
