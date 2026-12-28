"""Verify installed GELI and VeraCrypt closes through the native guardian."""

import hashlib
import os
import platform
import re
from pathlib import Path

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import file_observation
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for
from .freebsd_backing_case import PAGE, PAGE_APPEND, SECOND_FILE
from .freebsd_guardian_file_admin import CLI, FILE_SIZES, FIXTURE_ROOT, GUARDIAN, administrator_guardian_file_source
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = "freebsd-guardian-file"
BACKENDS = ("geli", "veracrypt")
FILE_SYSTEMS = tuple(FILE_SIZES)
CHECKS = ("guardian-file-lifecycle", "guardian-marker5-close-proof", "guardian-file-payload-restored")


def guardian_root(case):
    transaction = hashlib.sha256((case.plan_sha256 + "/" + case.planned["key"]).encode()).hexdigest()[:32]
    return Path(FIXTURE_ROOT) / transaction


def guardian_session(case, operation):
    scratch = guardian_root(case) / "scratch"
    return scratch / "work/vault.img", scratch / ("mount" if operation == OPERATION else "plain/mount")


def guardian_case_key(backend, filesystem):
    if backend not in BACKENDS or filesystem not in FILE_SYSTEMS:
        raise ValueError("F02 requires one of its own storage routes")
    return f"freebsd/F02/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default"


def freebsd_guardian_file_recipe(backend, filesystem):
    key = guardian_case_key(backend, filesystem)
    return {"schema": 1, "key": key, "id": "F02", "host": "freebsd", "suite": "platform",
            "operation": OPERATION,
            "artifact_kind": "installed", "timeout_seconds": 2700, "requires": [key_for("freebsd", "B05")],
            "fixture": "private-files", "privilege": "mixed", "phase": "exercise",
            "cleanup": "release-owned-storage",
            "parameters": {"backend": backend, "filesystem": filesystem, "input": dict(BITCOIN)},
            "assertions": [assertion(name) for name in ("installed-artifact-match", "pinned-input-match",
                           "storage-inventory-readable", *CHECKS, "installed-source-unchanged",
                           "native-inventory-restored", "cleanup-complete")]}


def close_proven(proof, request, uid):
    if not isinstance(proof, dict) or proof.get("guardian_protocol") != "freebsd-lkl-guardian-5" or not all(
            proof.get(name) is True for name in ("live_running_query", "provider_released", "session_retired")):
        return False
    if not isinstance(proof.get("session"), str) or re.fullmatch(r"[A-Za-z0-9-]{1,128}", proof["session"]) is None:
        return False
    terminal = proof.get("terminal")
    if not isinstance(terminal, dict):
        return False
    fixed = {"state": 7, "flags": 127, "checks": 1023, "wait_kind": 1, "wait_value": 0, "uid": uid,
             "filesystem": 2 if request["filesystem"] == "xfs" else 3, "component_sha256": request["guardian_sha256"]}
    if json_bytes({name: terminal.get(name) for name in fixed}) != json_bytes(fixed):
        return False
    for name, size in (("status", 2), ("provider", 4), ("native_fsid", 2)):
        value = terminal.get(name)
        if not isinstance(value, list) or len(value) != size or any(type(n) is not int or n < 0 for n in value) or not any(value):
            return False
    processes = [terminal.get(name) for name in ("guardian_pid", "worker_pid")]
    return (all(type(n) is int and n > 1 for n in processes) and processes[0] != processes[1]
            and type(terminal.get("sequence")) is int and terminal["sequence"] > 0)


def guardian_file_checks(reported, request, uid, gid):
    facts = reported.get("facts")
    if not isinstance(facts, dict):
        return False, False, False
    commands = facts.get("commands", [])
    if not isinstance(commands, list) or not all(isinstance(command, dict) for command in commands):
        return False, False, False
    observed = [{key: command.get(key) for key in ("action", "exit_code", "timed_out", "prompts")} for command in commands]
    expected = [{"action": action, "exit_code": 0, "timed_out": False, "prompts": prompts}
                for action, prompts in (("create", 2), ("mount", 1), ("unmount", 0), ("mount", 1), ("unmount", 0),
                                        ("mount", 1), ("unmount", 0))]
    lifecycle = (reported.get("status") == "observed" and type(reported.get("exit")) is int and reported["exit"] == 0
                 and facts.get("status") == "passed" and facts.get("os") == "FreeBSD"
                 and facts.get("commit") == request["product_commit"] and facts.get("binary_sha256") == request["cli_sha256"]
                 and facts.get("backend") == request["backend"] and facts.get("filesystem") == request["filesystem"]
                 and facts.get("credential") == "password" and facts.get("sudo_cli") is True
                 and facts.get("source_kind") == "file-container" and facts.get("mount_remaining") is False
                 and json_bytes(observed) == json_bytes(expected))
    proofs = [command.get("guardian_close") for command in commands if command.get("action") == "unmount"]
    closed = (len(proofs) == 3 and all(close_proven(proof, request, uid) for proof in proofs)
              and len({proof["session"] for proof in proofs}) == 3)
    initial = {"paper.pdf": BITCOIN["sha256"], "page.txt": hashlib.sha256(PAGE).hexdigest()}
    final = initial | {"page.txt": hashlib.sha256(PAGE + PAGE_APPEND).hexdigest(),
                       "second.txt": hashlib.sha256(SECOND_FILE).hexdigest()}
    payload = (facts.get("input_sha256") == facts.get("write_sha256") == initial
               and facts.get("append_sha256") == facts.get("verify_sha256") == final
               and facts.get("initial_root_metadata") == {"uid": uid, "gid": gid, "mode": "0o700"})
    return lifecycle, closed, payload


def freebsd_guardian_file_case(case, inputs, identity, state, fixture, owner):
    case.guard()
    params = case.recipe["parameters"]
    backend, filesystem = (params[name] for name in ("backend", "filesystem"))
    expected = freebsd_guardian_file_recipe(backend, filesystem)
    if (identity.host_id != "freebsd" or identity.system != "FreeBSD" or platform.system() != "FreeBSD"
            or os.getuid() <= 0 or os.getuid() != os.geteuid() or os.getuid() != identity.uid or owner["uid"] != identity.uid
            or case.recipe != expected or case.planned["key"] != expected["key"] or inputs.tools_archive is None):
        raise ValueError("guardian file close requires its original installed case and login")
    if installed_candidate(case, state) != CLI:
        raise ValueError("guardian file close requires the native installed CLI")
    observed = file_observation(fixture)
    if not observed["exists"]:
        case.block("setup", {"capability": "pinned-bitcoin-pdf", "available": False})
    case.add_evidence("pinned-input", observed)
    case.check("pinned-input-match", observed.get("regular") is True and observed.get("bytes") == BITCOIN["bytes"]
               and observed.get("sha256") == BITCOIN["sha256"])
    try:
        sudo, _ = administrator_file(identity.sudo)
        python = administrator_python()
        _, guardian_sha256 = administrator_file(GUARDIAN)
    except (OSError, ValueError):
        case.block("setup", {"capability": "native-freebsd-guardian-tools"})
    environment = private_environment(case, inputs)
    transaction = guardian_root(case).name
    request = {"owner": owner, "transaction": transaction, "backend": backend, "filesystem": filesystem,
               "product_commit": inputs.product["commit"], "tools": str(inputs.tools_archive), "tools_sha256": inputs.tools_sha256,
               "pdf": str(fixture), "cli_sha256": state["installed"]["files"][CLI.lstrip("/")]["sha256"],
               "guardian_sha256": guardian_sha256}
    argv = [sudo, "-n", "--", python, "-I", "-S", "-B", "-c", administrator_guardian_file_source()]
    stable, retired = exercise_guardian(case, inputs, identity, state, request, environment, argv)
    case.check("native-inventory-restored", stable and case.cleanup == "clean")
    case.check("cleanup-complete", retired and case.cleanup == "clean")


def exercise_guardian(case, inputs, identity, state, request, environment, argv):
    transaction = request["transaction"]
    _, before = capture_storage(case, inputs, identity, environment, "guardian-storage-before")
    if before.get("valid") is not True and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)

    def admin(action):
        execute = case.operation if action == "run" else case.cleanup_operation
        result = execute("guardian-" + action, argv, case.work, environment, control_input=json_bytes(request | {"action": action}))
        try:
            record = load_json(bounded_regular_file(result["log"], 65536)) if result["exit"] == 0 else {}
        except (OSError, ValueError):
            record = {}
        return result, record if isinstance(record, dict) else {}

    reported, stable, retired = {}, False, False
    case.cleanup = "unknown"
    try:
        result, reported = admin("run")
        case.add_evidence("guardian-file-native-result", reported)
        for name, passed in zip(CHECKS, guardian_file_checks(reported, request, os.getuid(), os.getgid())):
            case.check(name, passed and not case.retained, exit_value=result["exit"], log=result["published_log"],
                       failure_reason="timeout" if result["retained"] else "assertion")
        package = installed_package_unchanged(state)
        case.add_evidence("guardian-installed-final", package)
        case.check("installed-source-unchanged", package.get("bytes_match") is True and package.get("admin_owned") is True)
    finally:
        if reported.get("resources_restored") is True and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, "guardian-storage-after", cleanup=True)
            stable = after == before and not case.retained
            if stable:
                result, removal = admin("retire")
                retired = result["exit"] == 0 and removal == {"status": "removed", "removed": True} and not case.retained
                case.add_evidence("guardian-fixture-retirement", removal)
        if case.cleanup != "clean":
            case.cleanup = "clean" if stable and retired else "retained"
            if case.cleanup == "retained":
                case.retained.append({"kind": "freebsd-guardian-fixture", "transaction": transaction, "reason": "protocol"})
    return stable, retired
