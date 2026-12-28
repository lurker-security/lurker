"""Run the same package playbook an operator can run directly."""

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from lurker_env.common import console
from lurker_env.common.assets import read_test_modules
from lurker_env.common.control import Aborted
from lurker_env.common.inventory import ansible_root, default_site_path
from lurker_env.common.records import atomic_json
from lurker_env.common.source import private_directory
from lurker_env.common.transport.ssh import ssh_options

from .profiles import group_vars, target_profile


def inventory_for(host):
    """One verified SSH target. The operator's standalone inventory is independent."""
    profile = target_profile(host.profile_id)
    python = profile.get("native_python", "auto" if host.profile_id == "macos" else "/usr/bin/python3")
    target = {"ansible_connection": "ssh", "ansible_python_interpreter": python, "ansible_host": host.ssh}
    if host.user:
        target["ansible_user"] = host.user
    if host.port:
        target["ansible_port"] = host.port
    return {"lurker": {"children": {host.profile_id: {"hosts": {"env_target": target}}}}}


def install(site, host, roots, manifest, local):
    root = ansible_root()
    playbook = root / "playbooks/packages.yml"
    # External sites keep their own settings, isolated from the local inventory.
    config_dir = root if site.path.parent == default_site_path().parent else site.path.parent
    config = config_dir / "ansible.cfg"
    inventory = local / "target.yml"
    packages = group_vars(host.profile_id, site.path.parent)
    for path in (config, packages, playbook):
        if not path.is_file():
            raise ValueError(f"Missing {path}. See tools/lurker-env/ansible/README.md.")
    atomic_json(inventory, inventory_for(host))
    options = {
        "lurker_operation": manifest["operation"],
        "lurker_desktop_tests": read_test_modules()["desktop"],
        "lurker_output_root": str(Path(roots["work_root"]).parent),
        "lurker_cache_root": roots["cache_root"],
        "lurker_temp_root": roots["temp_root"],
        "lurker_result_root": roots["result_root"],
        "setup_owner": site.setup_owner,
        "upgrade": manifest["upgrade"],
    }
    log = local / "ansible.log"
    command = ["ansible-playbook", "-i", str(inventory), str(playbook), "--limit", "env_target",
               "--extra-vars", "@" + str(packages),
               "--ssh-extra-args", shlex.join(ssh_options()[1:]), "--extra-vars", json.dumps(options)]
    # With a remote TTY, sudo can emit terminal controls alongside the lock owner's JSON.
    scratch = private_directory(site.roots["temp_root"])
    env = dict(os.environ, TMPDIR=str(scratch), ANSIBLE_HOME=str(scratch / "ansible"),
               ANSIBLE_LOCAL_TEMP=str(scratch / "ansible/local"),
               ANSIBLE_SSH_CONTROL_PATH_DIR=str(scratch / "ssh"),
               ANSIBLE_CONFIG=str(config), ANSIBLE_HOST_PATTERN_MISMATCH="error",
               ANSIBLE_INVENTORY_UNPARSED_FAILED="true", ANSIBLE_HOST_KEY_CHECKING="true",
               PYTHONUNBUFFERED="1", ANSIBLE_SSH_USETTY="false", ANSIBLE_NOCOWS="1", ANSIBLE_FORCE_COLOR="0")
    if packages != group_vars(host.profile_id):
        # A site list replaces the platform file. Skip groups_plugins_play so
        # Ansible cannot restore package groups the site deliberately omitted.
        env["ANSIBLE_PRECEDENCE"] = (
            "all_inventory,groups_inventory,all_plugins_inventory,all_plugins_play,groups_plugins_inventory"
        )
    control = console.gate()
    if control:
        env.update(ANSIBLE_CALLBACKS_ENABLED="lurker_control", LURKER_ENV_CONTROL=str(control.root))
    with log.open("a") as output:
        # Concurrent SSH clients can set the coordinator's shared stdin to nonblocking.
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
    if result.returncode == 99 and control and control.intent()["action"] == "abort":
        raise Aborted("Ansible stopped between tasks. Completed changes are preserved.")
    if result.returncode:
        task = "Install host packages"
        problem = f"Ansible exited with {result.returncode}."
        for line in log.read_text(errors="replace").splitlines():
            if match := re.search(r"TASK \[(.*?)\]", line):
                task = match[1]
            if any(marker in line for marker in ("fatal:", "FAILED!", "UNREACHABLE!", "[ERROR]")):
                problem = line.strip()
                if "=>" in line:
                    try:
                        failure = json.loads(line.partition("=>")[2])
                        problem = str(failure.get("msg") or failure.get("stderr") or problem)
                    except (ValueError, AttributeError):
                        pass
        raise RuntimeError(f"Package setup failed during {task}.\n{problem}\nDetailed log {log}")
