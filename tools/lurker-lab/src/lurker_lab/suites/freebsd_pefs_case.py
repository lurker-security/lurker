"""Run the installed F04 PEFS case for one credential and verify native release."""

import hashlib
import os
from pathlib import Path
import platform
import re

from lurker_lab.common.records import json_bytes, sha256_file
from .age_passphrase import file_observation
from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .catalog import BITCOIN, assertion, key_for
from .freebsd_pefs_admin import CLI, administrator_pefs_source
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .pkg_inputs import administrator_file
from .pkg_program import administrator_python
from .schema import case_key
from .storage_inventory import capture_storage


OPERATION = "freebsd-pefs-ufs2"
PHASES = ("write", "append", "verify")
PAGE = ("Lurker filesystem payload.\nUnicode: Việt Nam — 日本語.\n" * 32).encode()
PAGE_APPEND = b"\nAppended after a normal encrypted-container reopen.\n"
SECOND_FILE = b"Created during the second mount.\n"
CHECKS = ("pefs-ufs2-backing", "pefs-credential-lifecycle", "pefs-payload-restored", "pefs-metadata-preserved")


def freebsd_pefs_recipe(credential):
    if credential not in ("passphrase", "keyfile"):
        raise ValueError("F04 requires its original passphrase or binary keyfile")
    key = f"freebsd/F04/pefs/ufs2/backing/file-backed-dir/mixed/cli/{credential}/none/default"
    case_key(key)
    return {"schema": 1, "key": key, "id": "F04", "host": "freebsd", "suite": "platform", "operation": OPERATION,
            "artifact_kind": "installed", "timeout_seconds": 2700, "requires": [key_for("freebsd", "B05")],
            "fixture": "private-files", "privilege": "mixed", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": {"credential": credential, "input": dict(BITCOIN)},
            "assertions": [assertion(name) for name in ("installed-artifact-match", "pinned-input-match",
                           "storage-inventory-readable", *CHECKS, "installed-source-unchanged",
                           "native-inventory-restored", "cleanup-complete")]}


def pefs_checks(observed, request, uid, gid):
    facts = observed.get("facts")
    if not isinstance(facts, dict):
        facts = {}
    credential = request["credential"]
    prompts = (2, 1, 0, 1, 0, 1, 0) if credential == "password" else (0,) * 7
    commands = [{"action": action, "exit_code": 0, "timed_out": False, "prompts": count}
                for action, count in zip(("create", "mount", "unmount", "mount", "unmount", "mount", "unmount"), prompts)]
    initial = {"paper.pdf": BITCOIN["sha256"], "page.txt": hashlib.sha256(PAGE).hexdigest()}
    final = initial | {"page.txt": hashlib.sha256(PAGE + PAGE_APPEND).hexdigest(),
                       "second.txt": hashlib.sha256(SECOND_FILE).hexdigest()}
    kernel = observed.get("module_kernel")
    return {
        CHECKS[0]: (observed.get("status") == "observed" and observed.get("backing_format") == "ufs2"
                    and isinstance(kernel, str) and re.fullmatch(r"[1-9][0-9]{6,7}", kernel) is not None),
        CHECKS[1]: (observed.get("exit") == 0 and observed.get("receipt_status") == "passed"
                    and facts.get("status") == "passed" and facts.get("os") == "FreeBSD"
                    and facts.get("commit") == request["product_commit"] and facts.get("binary_sha256") == request["cli_sha256"]
                    and facts.get("backend") == "pefs" and facts.get("filesystem") == "ufs2"
                    and facts.get("credential") == credential and facts.get("sudo_cli") is True
                    and facts.get("mount_remaining") is False and json_bytes(facts.get("commands")) == json_bytes(commands)),
        CHECKS[2]: (facts.get("input_sha256") == facts.get("write_sha256") == initial
                    and facts.get("append_sha256") == facts.get("verify_sha256") == final
                    and facts.get("initial_root_metadata") == {"uid": uid, "gid": gid, "mode": "0o700"}),
        CHECKS[3]: facts.get("pefs_metadata_preserved_after_close") == list(PHASES),
    }


def freebsd_pefs_case(case, inputs, identity, state, fixture, owner):
    case.guard()
    credential = case.recipe["parameters"]["credential"]
    expected = freebsd_pefs_recipe(credential)
    if (identity.host_id != "freebsd" or identity.system != "FreeBSD" or platform.system() != "FreeBSD"
            or os.getuid() <= 0 or os.getuid() != os.geteuid() or os.getuid() != identity.uid
            or case.recipe != expected or case.planned["key"] != expected["key"] or owner["uid"] != identity.uid):
        raise ValueError("F04 requires its original installed FreeBSD case and login")
    if installed_candidate(case, state) != CLI:
        raise ValueError("F04 requires the native installed CLI")
    fixture = Path(fixture)
    observed = file_observation(fixture)
    if not observed["exists"]:
        case.block("setup", {"capability": "pinned-bitcoin-pdf", "available": False})
    case.add_evidence("pinned-input", observed)
    case.check("pinned-input-match", observed.get("regular") is True and observed.get("bytes") == BITCOIN["bytes"]
               and observed.get("sha256") == BITCOIN["sha256"])
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("F04 programs differ from the frozen suite")
    try:
        sudo, _ = administrator_file(identity.sudo)
        python = administrator_python()
        administrator_file("/usr/local/sbin/pefs")
        administrator_file("/boot/modules/pefs.ko")
    except (OSError, ValueError):
        case.block("setup", {"capability": "native-freebsd-pefs-tools"})
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "pefs-storage-before")
    if before.get("valid") is not True and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)
    transaction = hashlib.sha256((case.plan_sha256 + "/" + expected["key"]).encode()).hexdigest()[:32]
    request = {"owner": owner, "transaction": transaction, "credential": "password" if credential == "passphrase" else "keyfile",
               "product_commit": inputs.product["commit"], "tools": str(inputs.tools_archive), "tools_sha256": inputs.tools_sha256,
               "pdf": str(fixture), "cli_sha256": state["installed"]["files"][CLI.lstrip("/")]["sha256"]}
    argv = [sudo, "-n", "--", python, "-I", "-S", "-B", "-c", administrator_pefs_source()]

    def admin(action):
        execute = case.operation if action == "run" else case.cleanup_operation
        result = execute("pefs-" + action, argv, case.work, environment, control_input=json_bytes(request | {"action": action}))
        try:
            record = load_json(bounded_regular_file(result["log"], 65536)) if result["exit"] == 0 else {}
        except (OSError, ValueError, KeyError, TypeError):
            record = {}
        return result, record if isinstance(record, dict) else {}

    reported, stable, retired = {}, False, False
    case.cleanup = "unknown"
    try:
        result, reported = admin("run")
        case.add_evidence("pefs-native-result", reported)
        checks = pefs_checks(reported, request, os.getuid(), os.getgid())
        for name in CHECKS:
            case.check(name, checks[name] and not case.retained, exit_value=result["exit"], log=result["published_log"],
                       failure_reason="timeout" if result["retained"] else "assertion")
        package = installed_package_unchanged(state)
        case.add_evidence("pefs-installed-source-final", package)
        case.check("installed-source-unchanged", package.get("bytes_match") is True and package.get("admin_owned") is True)
    finally:
        if reported.get("resources_restored") is True and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, "pefs-storage-after", cleanup=True)
            stable = after == before and not case.retained
            if stable:
                result, removal = admin("retire")
                retired = result["exit"] == 0 and removal == {"status": "removed", "removed": True} and not case.retained
                case.add_evidence("pefs-fixture-retirement", removal)
        case.cleanup = "clean" if stable and retired else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": "freebsd-pefs-fixture", "transaction": transaction, "reason": "protocol"})
    case.check("native-inventory-restored", stable)
    case.check("cleanup-complete", retired)
