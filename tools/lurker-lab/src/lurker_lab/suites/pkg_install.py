"""Native BSD B05/B06 adapters with protected package ownership and restoration."""

import os
from pathlib import Path

from lurker_lab.common.records import json_bytes
from .cases import CaseFailed
from .package_lifecycle import check_command, cycle_package, decode_operation, restore_package
from .pkg_build import build_pkg
from .pkg_mutation import ROOT_MUTATE
from .pkg_program import administrator_python
from .pkg_transaction import ROOT_PREPARE
from .workspace import source_clean


CONFLICTS = ("/usr/local/bin/lurker", "/usr/local/bin/lurker-helper", "/usr/local/bin/lurker-desktop",
             "/usr/local/libexec/lurker", "/usr/local/share/lurker")


def initial_installation(case, inputs):
    result = case.operation("initial-package-query", ["/usr/local/sbin/pkg", "query", "%n\t%v\t%o\t%p", "lurker"],
                            inputs.source, inputs.environment, timeout_seconds=30)
    if case.retained:
        case.check("initial-installation-restorable", False)
    observed = {"exit": result["exit"], "output": Path(result["log"]).read_text(),
                "conflicts": [name for name in CONFLICTS if os.path.lexists(name)]}
    case.add_evidence("initial-installation", observed)
    if observed["exit"] != 1 or observed["output"] or observed["conflicts"]:
        case.block("setup", {"capability": "initial-installation-restore", "observed": observed,
                             "required": "absent candidate paths or a verified export of the initial installation"})
    case.check("initial-installation-restorable", True)


def retain_uncertain(case, observation, transaction, action, *, valid):
    if observation.get("timed_out") is True and isinstance(observation.get("retained"), dict):
        case.retained.append({"kind": "process", **observation["retained"], "reason": "timeout"})
    elif observation.get("uncertain") is True or not valid:
        case.retained.append({"kind": "native-package-state", "transaction": transaction, "action": action, "reason": "protocol"})
    if case.retained:
        case.cleanup = "unknown"


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    transaction = state["package_transaction"]
    request = {"schema": 1, "action": action, "transaction": transaction["id"], "lock": transaction["lock"]}
    argv = [identity.sudo, "-n", transaction["python"], "-I", "-S", "-B", "-c", ROOT_MUTATE]
    operation = case.cleanup_operation if cleanup else case.operation
    result = operation("package-" + action, argv, inputs.source, inputs.environment,
                       timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(request))
    observed = decode_operation(case, ("cleanup-" if cleanup else "") + "package-" + action, result)
    valid = observed.get("transaction") == transaction["id"] and observed.get("action") == action
    retain_uncertain(case, observed, transaction["id"], action, valid=valid)
    code = observed.get("exit") if valid and type(observed.get("exit")) is int and result["exit"] == 0 else result["exit"] or None
    return result, observed, code


def restore_pkg(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_pkg(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)


def install_pkg(case, inputs, identity, state, transaction_id, lock):
    if identity.system not in {"FreeBSD", "DragonFly"}:
        raise ValueError("native PKG installation requires its BSD platform")
    source_clean(case, inputs)
    try:
        python = administrator_python()
    except (OSError, ValueError) as error:
        case.block("setup", {"capability": "native-administrator-python", "error": str(error)})
    initial_installation(case, inputs)
    candidate = build_pkg(case, inputs, identity, state)
    packet = {name: candidate[name] for name in ("sha256", "bytes", "files", "version", "abi", "altabi", "system", "osreldate", "dependencies")}
    packet["package"] = str(candidate["path"])
    request = {"schema": 1, "action": "prepare", "transaction": transaction_id, "lock": lock, "candidate": packet}
    result = case.operation("package-prepare", [identity.sudo, "-n", python, "-I", "-S", "-B", "-c", ROOT_PREPARE],
                            inputs.source, inputs.environment, timeout_seconds=600, control_input=json_bytes(request))
    prepared = decode_operation(case, "package-prepare", result)
    valid = prepared.get("transaction") == transaction_id and type(prepared.get("ready")) is bool
    retain_uncertain(case, prepared, transaction_id, "prepare", valid=valid)
    if result["exit"] != 0 or not valid or case.retained:
        check_command(case, "candidate-install-exit", result, result["exit"] or None)
    if prepared["ready"] is not True:
        case.block("setup", {"capability": "initial-installation-restore", "observed": prepared})
    state["package_transaction"] = {"id": transaction_id, "lock": lock, "python": python, "restored": False}
    case.cleanup = "unknown"
    try:
        result, installed, code = native_action(case, inputs, identity, state, "install")
        check_command(case, "candidate-install-exit", result, code)
        case.check("installed-bytes-match", installed.get("files", {}).get("bytes_match") is True)
        case.check("installed-admin-owned", installed.get("files", {}).get("admin_owned") is True)
    except CaseFailed:
        restore_pkg(case, inputs, identity, state)
        raise
    state["installed"] = {"path": "/usr/local/bin/lurker", "sha256": candidate["sha256"], "files": candidate["files"], "layout": "pkg"}
    state["artifacts"].append({"name": "B05-installed-candidate", "kind": "installed", "sha256": candidate["sha256"], "bytes": candidate["bytes"]})
    # B06 owns this admitted installation until it proves restoration.
    case.cleanup = "not-needed"
