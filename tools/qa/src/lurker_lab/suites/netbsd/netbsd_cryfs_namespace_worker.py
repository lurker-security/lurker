"""Run the fixed CryFS namespace workload with the login user's mount descriptor."""

import json
import os
from pathlib import Path
import platform
import sys

from lurker_lab.common.checks import native_probe
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.mount_probe import NativeMountProbe
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, run_payload_phase
from .netbsd_cryfs_mapping import cryfs_mount_matches
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs


def cryfs_namespace(request, observation):
    fields = {"vault", "mount", "compiled", "inputs", "journal"}
    if (platform.system() != "NetBSD" or os.getuid() != os.geteuid() or os.geteuid() == 0
            or not isinstance(request, dict) or set(request) != fields):
        raise ValueError("CryFS namespace worker requires its assigned NetBSD login user")
    vault, mount = request["vault"], request["mount"]
    journal = Path(request["journal"])
    if (not cryfs_mount_matches(mount, vault) or mount["root"]["uid"] != os.getuid()
            or not journal.is_absolute() or journal.is_relative_to(mount["mountpoint"])
            or journal.is_relative_to(vault) or journal.parent != journal.parent.resolve(strict=True)):
        raise ValueError("CryFS namespace worker lacks its independent admitted mount and journal")
    payloads = load_payload_inputs(request["inputs"])
    probe = NativeMountProbe(request["compiled"])
    with MountGuard(mount["mountpoint"], mount, os.getuid(), probe=probe) as guard:
        journal.mkdir(mode=0o700)
        observation["seed"] = run_payload_phase(guard, payloads, "write", journal / "seed")
        namespace = run_namespace_phase(guard, payloads, "write", journal / "namespace")
        observation["namespace"] = namespace
        if (namespace["status"] != "PASS" or namespace["protected_unchanged"] is not True
                or namespace["namespace_directory_remaining"] is not False
                or [step["id"] for step in namespace["actions"] if step["status"] == "PASS"] != list(NAMESPACE_ACTIONS)):
            raise ValueError("CryFS namespace workload did not complete all operations")


def main():
    observation = {"status": "FAIL"}
    try:
        data = sys.stdin.buffer.read(32769)
        if len(data) > 32768:
            raise ValueError("CryFS namespace request exceeds its maximum length")
        cryfs_namespace(load_json(data), observation)
        observation["status"] = "PASS"
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        observation["error_type"] = type(error).__name__
        if isinstance(error, PayloadFailure):
            observation["failed_workload"] = error.receipt
    finally:
        for child in native_probe._probe_children:
            child.wait()
    print(json.dumps(observation, sort_keys=True, allow_nan=False), flush=True)
    return 0 if observation["status"] == "PASS" else 1
