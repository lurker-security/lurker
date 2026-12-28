"""Run the same package playbook an operator can run directly."""

import json
import os
import re
from pathlib import Path
import shlex
import subprocess

from lurker_env.common.assets import read_test_modules
from lurker_env.common.source import private_directory
from lurker_env.common.transport.ssh import ssh_options


def install(site, host, roots, manifest, local):
    import yaml

    conf = site.path.parent
    inventory = conf / "inventory.yml"
    config = conf / "ansible.cfg"
    playbook = conf.parent / "src/ansible/packages.yml"
    for path in (inventory, config, playbook):
        if not path.is_file():
            raise ValueError(f"Missing {path}. See tools/lurker-env/src/ansible/README.md.")
    # Ansible can exit successfully when the inventory contains no hosts.
    try:
        hosts = yaml.safe_load(inventory.read_bytes())["lurker"]["children"][host.id]["hosts"]
    except (yaml.YAMLError, KeyError, TypeError) as error:
        raise ValueError(f"Invalid inventory for {host.id} in {inventory}.") from error
    if not isinstance(hosts, dict) or len(hosts) != 1:
        raise ValueError(f"Apply needs one host in the {host.id} group in {inventory}.")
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
    command = ["ansible-playbook", "-i", str(inventory), str(playbook), "--limit", host.id,
               "--ssh-extra-args", shlex.join(ssh_options()[1:]), "--extra-vars", json.dumps(options)]
    # With a remote TTY, sudo can emit terminal controls alongside the lock owner's JSON.
    scratch = private_directory(site.roots["temp_root"])
    env = dict(os.environ, TMPDIR=str(scratch), ANSIBLE_HOME=str(scratch / "ansible"),
               ANSIBLE_LOCAL_TEMP=str(scratch / "ansible/local"),
               ANSIBLE_SSH_CONTROL_PATH_DIR=str(scratch / "ssh"),
               ANSIBLE_CONFIG=str(config), ANSIBLE_HOST_PATTERN_MISMATCH="error",
               ANSIBLE_INVENTORY_UNPARSED_FAILED="true", ANSIBLE_HOST_KEY_CHECKING="true",
               ANSIBLE_SSH_USETTY="false", ANSIBLE_NOCOWS="1", ANSIBLE_FORCE_COLOR="0")
    with log.open("a") as output:
        # Concurrent SSH clients can set the coordinator's shared stdin to nonblocking.
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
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
