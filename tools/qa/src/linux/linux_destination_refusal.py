"""Prove that an installed create refusal preserves its existing destination."""

import fcntl
import os
import platform
import secrets
from operator import eq

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.file_crypto.file_objects import descriptor_snapshot, object_snapshot
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_create_policy import no_private_sessions
from .linux_destination_recipe import linux_destination_recipe
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage


SENTINEL = b"Lurker V07 existing destination\n"


def original_lease_released(target, original, *, same_snapshot=eq):
    descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not same_snapshot(original, descriptor_snapshot(descriptor)):
            return False
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return same_snapshot(original, object_snapshot(target))
    finally:
        os.close(descriptor)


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
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    target = payload / "existing-container"
    atomic_bytes(target, SENTINEL)
    original = object_snapshot(target)
    case.cleanup = "unknown"
    clean = {"clean": False}

    try:
        case.check("fixture-ready", original.get("valid") is True and original.get("mode") == 0o100600
                   and original.get("links") == 1 and original.get("uid") == identity.uid
                   and original.get("gid") == os.getgid() and original.get("bytes") == len(SENTINEL))
        login = recipe["privilege"] == "login-user"
        from lurker_lab.suites.storage.storage_commands import method_options
        argv = [binary, "create", *method_options(recipe["parameters"]["backend"]),
                "--filesystem", recipe["parameters"]["filesystem"], str(target), "--size=512MiB"]
        prompts = ["Passphrase: ", "Confirm passphrase: "] if login else []
        secret = secrets.token_urlsafe(24).encode("ascii") if login else None
        try:
            result = case.private_terminal_operation("refuse", argv, case.work, environment, inputs,
                                                     prompts, [secret] * len(prompts), timeout_seconds=60)
        finally:
            secret = None
        terminal_check(case, "refuse-terminal-protocol", result)
        case.check("refuse-exit", result["exit"])
        case.check("refuse-diagnostic", result["diagnostics"].get("existing-destination") is True)
        observed = object_snapshot(target)
        case.add_evidence("destination-identity", {"before": original, "after": observed})
        case.check("destination-unchanged", observed == original and os.listdir(payload) == [target.name])
        _, after = capture_storage(case, inputs, identity, environment, "storage-after")
        case.check("native-inventory-restored", before == after)
        case.check("no-active-create-lease",
                   original_lease_released(target, original) and no_private_sessions(environment["TMPDIR"]))
        installed = installed_package_unchanged(state)
        case.add_evidence("installed-source-final", installed)
        case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
    finally:
        if not case.retained:
            try:
                _, final = capture_storage(case, inputs, identity, environment, "storage-at-cleanup", cleanup=True)
                if (before == final and os.listdir(payload) == [target.name]
                        and original_lease_released(target, original) and no_private_sessions(environment["TMPDIR"])):
                    clean = cleanup_private_trees(case)
            except (OSError, ValueError):
                pass
        case.cleanup = "clean" if clean["clean"] else "retained"
        if not clean["clean"] and not case.retained:
            case.retained.append({"kind": "linux-create-destination", "operation": str(case.work), "reason": "protocol"})
        case.add_evidence("destination-cleanup", clean)
    case.check("cleanup-complete", clean["clean"])
