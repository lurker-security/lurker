"""Exercise managed inventories with real Ansible, restricted to the offline list task."""

import os
import shutil
import sys
import time
from collections import Counter

import pytest

from lurker_center.jobs import Center, operation_root
from lurker_center.workspace import TERMINAL
from lurker_env.common.records import read_json
from lurker_env.common.transport.ssh import NATIVE_IDENTITIES
from lurker_env.environment.profiles import load_profile

RELEASES = {
    "archlinux": "",
    "debian": "13",
    "ubuntu": "26.04",
    "fedora": "45",
    "opensuse": "16.1",
    "gentoo": "",
    "freebsd": "15.2-RELEASE",
    "netbsd": "11.1",
    "openbsd": "8.0",
    "dragonflybsd": "6.4-RELEASE",
    "macos": "27.0",
}

# Read only fixture files. Never execute a supplied command or connect to a host.
TRANSPORT = r"""
import pathlib, shlex, sys
here = pathlib.Path(__file__).parent
name = sys.argv[-2]
command = shlex.split(sys.argv[-1])
assert sys.argv[-6:-2] == ["-l", "builder", "-p", "2222"]
if "lurker-lab-lock" in command:
    action = command[command.index("lurker-lab-lock") + 1]
    assert action in ("acquire", "release")
    if action == "acquire":
        print(command[-1])
else:
    assert any("machine-id" in arg for arg in command)
    print((here / name).read_text(), end="")
    action = "probe"
with (here / "contacts").open("a") as stream:
    print(name, action, file=stream)
"""


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="Ansible extra is unavailable")
def test_managed_playbook_targets_each_configured_profile_once(tmp_path, monkeypatch):
    playbook = shutil.which("ansible-playbook")
    wrapper = f'import os, sys\nos.execv({playbook!r}, [{playbook!r}, *sys.argv[1:], "--tags", "list"])\n'
    for tool, body in [("ssh", TRANSPORT), ("ansible-playbook", wrapper)]:
        executable = tmp_path / tool
        executable.write_text(f"#!{sys.executable}\n" + body)
        executable.chmod(0o700)
    monkeypatch.delenv("LURKER_LAB_SSH_CONFIG", raising=False)
    monkeypatch.setenv("ANSIBLE_SSH_EXECUTABLE", str(tmp_path / "ssh"))
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    site = tmp_path / "site.toml"
    (tmp_path / "ansible.cfg").write_text("[defaults]\nhost_key_checking = True\n")
    site.write_text(f'output_root = "{tmp_path}/output"\nparallel_hosts = 3\n[hosts]\n')
    center = Center(site)
    for profile, (system, arch, distribution) in NATIVE_IDENTITIES.items():
        alias = f"{profile}.test"
        center.update_host(
            "add", f"{profile}-01", {"platform": profile, "ssh": alias, "user": "builder", "port": 2222}
        )
        release = RELEASES[profile]
        (tmp_path / alias).write_text(
            f"system\t{system}\narch\t{arch}\nrelease\t{release or '6.1'}\nuid\t1001\nhome\t/home/dev\n"
            f"machine\t{alias}\nboot\tboot123\nsudo\t/usr/bin/sudo\nsudo_uid\t0\n"
            f"ID\t{distribution or ''}\nVERSION_ID\t{release}\n"
        )

    jobs = center.submit("ansible", "all")
    assert len(jobs) == len(RELEASES)
    assert sum(job["status"] == "running" for job in jobs) == 3
    deadline = time.monotonic() + 90
    while any(job["status"] not in TERMINAL for job in jobs) and time.monotonic() < deadline:
        time.sleep(0.2)
        jobs = center.snapshot()["jobs"]
    assert all(job["status"] == "succeeded" for job in jobs), [
        (job["host"], job["detail"]) for job in jobs if job["status"] != "succeeded"
    ]
    contacts = Counter((tmp_path / "contacts").read_text().splitlines())
    for job in jobs:
        profile = job["platform"]
        alias = f"{profile}.test"
        assert contacts[f"{alias} acquire"] == contacts[f"{alias} release"] == 1
        directory = operation_root(center.site(), job) / "hosts" / job["host"]
        target = read_json(directory / "target.yml")["lurker"]["children"]
        assert list(target) == [profile]
        connection = target[profile]["hosts"]["env_target"]
        assert connection["ansible_host"] == alias
        assert connection["ansible_user"] == "builder" and connection["ansible_port"] == 2222
        log = (directory / "ansible.log").read_text()
        assert "ok: [env_target]" in log
        manager = load_profile(profile)["manager"]
        assert f'"manager": "{manager}"' in log
