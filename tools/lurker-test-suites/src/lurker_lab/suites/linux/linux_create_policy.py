"""Script installed CLI policy refusals without creating or mounting a vault."""

import os
import platform
import secrets
import stat

from lurker_lab.common.records import atomic_bytes, json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.file_crypto.file_objects import object_snapshot
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_cross_mode_control import userspace_directory
from .linux_userspace_mount import volume_sessions
from .linux_state import storage_restored
from .linux_create_policy_recipe import linux_create_policy_recipe
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage


SENTINEL = b"Preserve this unrelated policy-test file.\n"


def no_private_sessions(source=None, point=None, *, identity=None):
    """Keep the runtime checks. Ignore identified volumes outside the grant."""
    runtime = None
    try:
        path = userspace_directory()
        try:
            runtime = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return True
        info = os.fstat(runtime)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return False
        entries = os.listdir(runtime)
        if source is not None:
            if volume_sessions(path, source, point, identity=identity):
                return False
            entries = [entry for entry in entries if not entry.startswith("volume-")]
        if not entries:
            return True
        if entries != ["operation.lock"]:
            return False
        lock = os.stat("operation.lock", dir_fd=runtime, follow_symlinks=False)
        return (stat.S_ISREG(lock.st_mode) and lock.st_uid == os.getuid() and lock.st_nlink == 1
                and stat.S_IMODE(lock.st_mode) == 0o600 and lock.st_size == 0)
    except (OSError, ValueError):
        return False
    finally:
        if runtime is not None:
            os.close(runtime)


def linux_create_policy(case, inputs, identity, state):
    expected = linux_create_policy_recipe(identity.host_id, case.recipe["parameters"]["filesystem"])
    if (platform.system() != "Linux" or identity.system != "Linux" or os.getuid() != os.geteuid()
            or os.getuid() != identity.uid or os.geteuid() == 0 or case.retained or case.status != "PASS"
            or json_bytes(case.recipe) != json_bytes(expected) or case.planned["key"] != expected["key"]):
        raise ValueError("L08 requires its original native login-user file-refusal recipe")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    key, sentinel, target = (payload / name for name in ("key.bin", "sentinel.bin", "target.img"))
    credential = secrets.token_bytes(32)
    atomic_bytes(key, credential)
    atomic_bytes(sentinel, SENTINEL)
    original_key, original_sentinel = object_snapshot(key), object_snapshot(sentinel)
    case.cleanup = "unknown"
    ready = same = False
    clean = {"clean": False}

    def preserved():
        try:
            return (not os.path.lexists(target) and set(os.listdir(payload)) == {"key.bin", "sentinel.bin"}
                    and object_snapshot(key) == original_key and object_snapshot(sentinel) == original_sentinel
                    and no_private_sessions(target))
        except (OSError, ValueError):
            return False

    try:
        case.check("fixture-ready", original_key.get("valid") is True and original_key.get("mode") == 0o100600
                   and original_key.get("links") == 1 and original_key.get("bytes") == 32
                   and original_sentinel.get("valid") is True and not os.path.lexists(target))
        argv = [binary, "create", "--method", "veracrypt", "--cipher", "aes",
                "--filesystem", expected["parameters"]["filesystem"], "--key-file", str(key), str(target), "--size=512MiB"]
        result = case.private_operation("refuse", argv, case.work, environment, inputs, timeout_seconds=30)
        terminal_check(case, "refuse-terminal-protocol", result)
        case.check("refuse-exit", result["exit"])
        case.check("refuse-diagnostic", result["diagnostics"].get("policy") is True)
        case.check("target-absent", not os.path.lexists(target))
        case.check("sentinel-unchanged", object_snapshot(sentinel) == original_sentinel)
        case.check("keyfile-unchanged", object_snapshot(key) == original_key)
        case.check("sessions-absent", no_private_sessions(target))
        try:
            observed = installed_package_unchanged(state)
        except (OSError, ValueError, KeyError, TypeError):
            observed = {"bytes_match": False, "admin_owned": False}
        case.add_evidence("installed-source-final", observed)
        case.check("installed-source-unchanged", observed.get("bytes_match") is True and observed.get("admin_owned") is True)
        ready = True
    finally:
        credential = None
        if not case.retained:
            try:
                _, after = capture_storage(case, inputs, identity, environment, "storage-after", cleanup=True)
            except (OSError, ValueError, KeyError, TypeError):
                after = {"valid": False}
            same = storage_restored(before, after)
            case.add_evidence("policy-cleanup-observation", {"native_inventory_restored": same,
                                                            "private_fixture_preserved": preserved()})
            if same and preserved():
                clean = cleanup_private_trees(case)
            case.cleanup = "clean" if same and clean["clean"] else "retained"
        else:
            same = False
            case.cleanup = "retained"
        if case.cleanup != "clean":
            case.retained.append({"kind": "linux-create-policy-fixture", "operation": str(case.work), "reason": "protocol"})
        case.add_evidence("policy-cleanup", clean)
    if ready:
        case.check("native-inventory-restored", same)
        case.check("cleanup-complete", clean["clean"])
