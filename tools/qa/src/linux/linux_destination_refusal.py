"""Prove that an installed create refusal preserves its existing destination."""

import os
import platform

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.file_crypto.file_objects import object_snapshot
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_create_policy import no_private_sessions
from .linux_destination_recipe import linux_destination_recipe
from lurker_lab.suites.interfaces.private_cleanup import grant_directories
from lurker_lab.suites.storage.destination import original_lease_released, run_destination
from lurker_lab.suites.storage.storage_inventory import capture_storage


SENTINEL = b"Lurker V07 existing destination\n"


def linux_destination_refusal(case, inputs, identity, state):
    recipe = linux_destination_recipe(identity.host_id, case.recipe["parameters"]["backend"], case.recipe["privilege"])
    if (platform.system() != "Linux" or identity.system != "Linux" or os.getuid() != os.geteuid()
            or os.getuid() != identity.uid or identity.uid == 0 or case.retained or case.status != "PASS"
            or case.recipe != recipe or case.planned["key"] != recipe["key"]):
        raise ValueError("V07 requires its original Linux login user and frozen case")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    [payload] = grant_directories(case, "payload")
    target = payload / "existing-container"
    atomic_bytes(target, SENTINEL)
    original = object_snapshot(target)

    def actions(case):
        case.check("fixture-ready", original.get("valid") is True and original.get("mode") == 0o100600
                   and original.get("links") == 1 and original.get("uid") == identity.uid
                   and original.get("gid") == os.getgid() and original.get("bytes") == len(SENTINEL))
        login = recipe["privilege"] == "login-user"
        from lurker_lab.suites.storage.storage_commands import method_options
        argv = [binary, "create", *method_options(recipe["parameters"]["backend"]),
                "--filesystem", recipe["parameters"]["filesystem"], "--mode", "unprivileged" if login else "privileged",
                str(target), "--size=512MiB"]
        result = case.private_terminal_operation("refuse", argv, case.work, environment, inputs, [], [], timeout_seconds=60)
        terminal_check(case, "refuse-terminal-protocol", result)
        case.check("refuse-exit", result["exit"])
        case.check("refuse-diagnostic", result["diagnostics"].get("existing-destination") is True)
        observed = object_snapshot(target)
        case.add_evidence("destination-identity", {"before": original, "after": observed})
        case.check("destination-unchanged", observed == original and os.listdir(payload) == [target.name])
        _, after = capture_storage(case, inputs, identity, environment, "storage-after")
        case.check("native-inventory-restored", before == after)
        case.check("no-active-create-lease",
                   original_lease_released(target, original) and no_private_sessions(target))
        installed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)

    def released():
        _, final = capture_storage(case, inputs, identity, environment, "storage-at-cleanup", cleanup=True)
        return before == final and original_lease_released(target, original) and no_private_sessions(target)

    run_destination(case, 'linux', target, original, actions, released)
