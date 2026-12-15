"""Native B05/B06 DEB lifecycle, with a separate restoration evidence path."""

import os
from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import CaseFailed
from .deb_transaction import ROOT_MUTATE, ROOT_PREPARE
from .package_lifecycle import check_command, cycle_package, decode_operation, restore_package
from lurker_lab.suites.workspace import source_clean


def initial_installation(case, inputs):
    query = case.operation("initial-package-query", ["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\t${Architecture}\n", "lurker"],
                           inputs.source, inputs.environment, timeout_seconds=30)
    if case.retained:
        case.check("initial-installation-restorable", False)
    audit = case.operation("initial-package-audit", ["/usr/bin/dpkg", "--audit"], inputs.source, inputs.environment, timeout_seconds=30)
    conflicts = [name for name in ("/usr/lib/lurker", "/usr/bin/lurker", "/usr/bin/lurker-desktop",
                                   "/usr/share/applications/io.lurker.desktop.desktop", "/usr/share/pixmaps/lurker.png") if os.path.lexists(name)]
    observed = {"query_exit": query["exit"], "query": Path(query["log"]).read_text(), "audit_exit": audit["exit"],
                "audit": Path(audit["log"]).read_text(), "conflicts": conflicts}
    case.add_evidence("initial-installation", observed)
    if case.retained:
        case.check("initial-installation-restorable", False)
    ready = query["exit"] == 1 and audit["exit"] == 0 and not observed["audit"].strip() and not conflicts
    if not ready:
        case.block("setup", {"capability": "initial-installation-restore", "observed": observed,
                             "required": "absent candidate paths or a verified export of the initial installation"})
    case.check("initial-installation-restorable", True)


def native_action(case, inputs, identity, state, action, *, cleanup=False):
    candidate, transaction = state["candidate"], state["package_transaction"]
    packet = {"schema": 1, "action": action, "transaction": transaction["id"], "lock": transaction["lock"],
              "files": candidate["files"], "version": candidate["version"], "architecture": candidate["architecture"]}
    argv = [identity.sudo, "-n", "/usr/bin/python3", "-I", "-S", "-c", ROOT_MUTATE]
    operation = case.cleanup_operation if cleanup else case.operation
    label = "package-" + action
    result = operation(label, argv, inputs.source, inputs.environment, timeout_seconds=600 if cleanup else 7200, control_input=json_bytes(packet))
    observation = decode_operation(case, ("cleanup-" if cleanup else "") + label, result)
    valid = (observation.get("transaction") == transaction["id"] and observation.get("action") == action)
    code = observation.get("exit") if valid and type(observation.get("exit")) is int and result["exit"] == 0 else result["exit"] or None
    return result, observation, code


def install_deb(case, inputs, identity, state, assets, transaction_id, lock, *, saved=False):
    if not saved or case.plan["schema"] != 3:
        source_clean(case, inputs)
    initial_installation(case, inputs)
    if saved:
        candidate = state["candidate"]
    else:
        from lurker_lab.build.deb_build import build_deb
        candidate = build_deb(case, inputs, identity, state, assets)
    request = {"schema": 1, "action": "prepare", "transaction": transaction_id, "lock": lock,
               "package": str(candidate["path"]), "sha256": candidate["sha256"], "bytes": candidate["bytes"]}
    result = case.operation("package-prepare", [identity.sudo, "-n", "/usr/bin/python3", "-I", "-S", "-c", ROOT_PREPARE],
                            inputs.source, inputs.environment, timeout_seconds=600, control_input=json_bytes(request))
    prepared = decode_operation(case, "package-prepare", result)
    if result["exit"] != 0 or prepared.get("transaction") != transaction_id:
        check_command(case, "candidate-install-exit", result, result["exit"] or None)
    if prepared.get("ready") is not True:
        case.block("setup", {"capability": "initial-installation-restore", "observed": prepared})
    state["package_transaction"] = {"id": transaction_id, "lock": lock, "restored": False}
    case.cleanup = "unknown"
    try:
        result, installed, code = native_action(case, inputs, identity, state, "install")
        check_command(case, "candidate-install-exit", result, code)
        case.check("installed-bytes-match", installed.get("files", {}).get("bytes_match") is True)
        case.check("installed-admin-owned", installed.get("files", {}).get("admin_owned") is True)
    except CaseFailed:
        restore_deb(case, inputs, identity, state)
        raise
    state["installed"] = {"path": "/usr/lib/lurker/bin/lurker", "sha256": candidate["sha256"], "files": candidate["files"]}
    state["artifacts"].append({"name": "B05-installed-candidate", "kind": "installed", "sha256": candidate["sha256"], "bytes": candidate["bytes"]})
    # Ownership transfers to B06. The worker must retain its host lock until restore.
    case.cleanup = "not-needed"


def restore_deb(case, inputs, identity, state):
    return restore_package(case, inputs, identity, state, native_action)


def cycle_deb(case, inputs, identity, state):
    return cycle_package(case, inputs, identity, state, native_action)
