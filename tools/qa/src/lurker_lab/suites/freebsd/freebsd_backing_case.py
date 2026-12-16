"""Run the installed FreeBSD CryFS and PEFS cases with verified native backing."""

import hashlib
import os
from pathlib import Path
import platform
import re

from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.suites.file_crypto.age_passphrase import file_observation
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for
from .freebsd_backing_admin import CLI, administrator_backing_source
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = "freebsd-pefs-ufs2"
CRYFS_OPERATION = "freebsd-cryfs-backing"
CRYFS_TOOLS = {"ntfs": ("/usr/local/sbin/mkntfs", "/usr/local/bin/ntfs-3g"),
               "exfat": ("/usr/local/sbin/mkfs.exfat", "/usr/local/sbin/mount.exfat")}
CRYFS_MANIFEST = "/usr/local/share/lurker/provenance/cryfs.json"
PEFS_TOOLS = ("/usr/local/sbin/pefs", "/boot/modules/pefs.ko")
PHASES = ("write", "append", "verify")
PAGE = ("Lurker filesystem payload.\nUnicode: Việt Nam — 日本語.\n" * 32).encode()
PAGE_APPEND = b"\nAppended after a normal encrypted-container reopen.\n"
SECOND_FILE = b"Created during the second mount.\n"
CHECKS = ("pefs-ufs2-backing", "pefs-credential-lifecycle", "pefs-payload-restored", "pefs-metadata-preserved")
CRYFS_CHECKS = ("cryfs-package-unpatched", "cryfs-native-backing", "cryfs-credential-lifecycle", "cryfs-payload-restored")
PEFS_PROFILE = {"cipher": "aes256-xts", "declared_password_iterations": 600000, "verifier_database": True}


def freebsd_pefs_recipe(credential):
    if credential not in ("passphrase", "keyfile"):
        raise ValueError("F04 requires its original passphrase or binary keyfile")
    key = f"freebsd/F04/pefs/ufs2/backing/file-backed-dir/mixed/cli/{credential}/none/default"
    return backing_recipe(key, "F04", OPERATION, {"credential": credential}, CHECKS)


def freebsd_pefs_metadata_recipe(credential):
    procedure = freebsd_pefs_recipe(credential)
    recipe = backing_recipe(procedure['key'].replace('/F04/', '/V09/'), 'V09', OPERATION,
                            {"credential": credential, "profile": dict(PEFS_PROFILE)}, (*CHECKS, "pefs-create-profile-match"))
    return recipe | {'suite': 'storage'}


def freebsd_cryfs_recipe(filesystem):
    if filesystem not in CRYFS_TOOLS:
        raise ValueError("F03 requires an admitted native NTFS or exFAT fixture")
    key = f"freebsd/F03/cryfs/{filesystem}/backing/file-backed-dir/mixed/cli/passphrase/none/default"
    return backing_recipe(key, "F03", CRYFS_OPERATION, {"filesystem": filesystem}, CRYFS_CHECKS)


def backing_recipe(key, identifier, operation, selection, checks):
    case_key(key)
    return {"schema": 1, "key": key, "id": identifier, "host": "freebsd", "suite": "platform", "operation": operation,
            "artifact_kind": "installed", "timeout_seconds": 2700, "requires": [key_for("freebsd", "B05")],
            "fixture": "private-files", "privilege": "mixed", "phase": "exercise", "cleanup": "release-owned-storage",
            "parameters": selection | {"input": dict(BITCOIN)},
            "assertions": [assertion(name) for name in ("installed-artifact-match", "pinned-input-match",
                           "storage-inventory-readable", *checks, "installed-source-unchanged",
                           "native-inventory-restored", "cleanup-complete")]}


def backing_checks(observed, request, uid, gid, backend):
    facts = observed.get("facts")
    if not isinstance(facts, dict):
        facts = {}
    pefs = backend == "pefs"
    credential = request["credential"] if pefs else "password"
    filesystem = "ufs2" if pefs else request["backing"]
    prompts = (2, 1, 0, 1, 0, 1, 0) if credential == "password" else (0,) * 7
    commands = [{"action": action, "exit_code": 0, "timed_out": False, "prompts": count}
                for action, count in zip(("create", "mount", "unmount", "mount", "unmount", "mount", "unmount"), prompts)]
    initial = {"paper.pdf": BITCOIN["sha256"], "page.txt": hashlib.sha256(PAGE).hexdigest()}
    final = initial | {"page.txt": hashlib.sha256(PAGE + PAGE_APPEND).hexdigest(),
                       "second.txt": hashlib.sha256(SECOND_FILE).hexdigest()}
    kernel = observed.get("module_kernel")
    backing = observed.get("status") == "observed" and observed.get("backing_format") == filesystem
    lifecycle = (type(observed.get("exit")) is int and observed["exit"] == 0 and observed.get("receipt_status") == "passed"
                 and facts.get("status") == "passed" and facts.get("os") == "FreeBSD"
                 and facts.get("commit") == request["product_commit"] and facts.get("binary_sha256") == request["cli_sha256"]
                 and facts.get("backend") == backend and facts.get("filesystem") == filesystem
                 and facts.get("credential") == credential and facts.get("sudo_cli") is pefs
                 and facts.get("mount_remaining") is False and json_bytes(facts.get("commands")) == json_bytes(commands))
    payload = (facts.get("input_sha256") == facts.get("write_sha256") == initial
               and facts.get("append_sha256") == facts.get("verify_sha256") == final
               and facts.get("initial_root_metadata") == {"uid": uid, "gid": gid, "mode": "0o700"})
    if pefs:
        return dict(zip(CHECKS, (backing and isinstance(kernel, str) and re.fullmatch(r"[1-9][0-9]{6,7}", kernel) is not None,
                                 lifecycle, payload, facts.get("pefs_metadata_preserved_after_close") == list(PHASES))))
    return dict(zip(CRYFS_CHECKS, (observed.get("patches") == {} and observed.get("cryfs_revision") == request["cryfs_revision"],
                                   backing, lifecycle, payload)))


def freebsd_backing_case(case, inputs, identity, state, fixture, owner):
    case.guard()
    params = case.recipe["parameters"]
    metadata = case.recipe["id"] == "V09"
    pefs = case.recipe["id"] == "F04" or metadata
    backend = "pefs" if pefs else "cryfs"
    if pefs:
        recipe = freebsd_pefs_metadata_recipe if metadata else freebsd_pefs_recipe
        expected = recipe(params['credential'])
    else:
        expected = freebsd_cryfs_recipe(params['filesystem'])
    if (identity.host_id != "freebsd" or identity.system != "FreeBSD" or platform.system() != "FreeBSD"
            or os.getuid() <= 0 or os.getuid() != os.geteuid() or os.getuid() != identity.uid
            or case.recipe != expected or case.planned["key"] != expected["key"] or owner["uid"] != identity.uid):
        raise ValueError("FreeBSD backing requires its original installed case and login")
    if installed_candidate(case, state) != CLI:
        raise ValueError("FreeBSD backing requires the native installed CLI")
    fixture = Path(fixture)
    observed = file_observation(fixture)
    if not observed["exists"]:
        case.block("setup", {"capability": "pinned-bitcoin-pdf", "available": False})
    case.add_evidence("pinned-input", observed)
    case.check("pinned-input-match", observed.get("regular") is True and observed.get("bytes") == BITCOIN["bytes"]
               and observed.get("sha256") == BITCOIN["sha256"])
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("FreeBSD backing programs differ from the frozen suite")
    try:
        sudo, _ = administrator_file(identity.sudo)
        python = administrator_python()
        for name in PEFS_TOOLS if pefs else CRYFS_TOOLS[params["filesystem"]]:
            administrator_file(name)
    except (OSError, ValueError):
        case.block("setup", {"capability": "native-freebsd-" + backend + "-tools"})
    if not pefs:
        try:
            manifest = load_json(bounded_regular_file(CRYFS_MANIFEST, 65536))
            revision = manifest["revision"]
            matched = (manifest["target"]["os"] == "FreeBSD" and manifest["patches"] == {}
                       and isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision) is not None)
        except (OSError, ValueError, KeyError, TypeError):
            matched = False
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, backend + "-storage-before")
    if before.get("valid") is not True and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)
    if not pefs:
        case.check("cryfs-package-unpatched", matched)
    transaction = hashlib.sha256((case.plan_sha256 + "/" + expected["key"]).encode()).hexdigest()[:32]
    selection = ({"credential": "password" if params["credential"] == "passphrase" else "keyfile"}
                 if pefs else {"backing": params["filesystem"]})
    request = {"owner": owner, "transaction": transaction, **selection,
               "product_commit": inputs.product["commit"], "tools": str(inputs.tools_archive), "tools_sha256": inputs.tools_sha256,
               "pdf": str(fixture), "cli_sha256": state["installed"]["files"][CLI.lstrip("/")]["sha256"]}
    argv = [sudo, "-n", "--", python, "-I", "-S", "-B", "-c", administrator_backing_source(backend)]

    def admin(action):
        execute = case.operation if action == "run" else case.cleanup_operation
        result = execute(backend + "-" + action, argv, case.work, environment, control_input=json_bytes(request | {"action": action}))
        try:
            record = load_json(bounded_regular_file(result["log"], 65536)) if result["exit"] == 0 else {}
        except (OSError, ValueError, KeyError, TypeError):
            record = {}
        return result, record if isinstance(record, dict) else {}

    reported, stable, retired = {}, False, False
    case.cleanup = "unknown"
    try:
        result, reported = admin("run")
        case.add_evidence(backend + "-native-result", reported)
        facts_request = request if pefs else request | {"cryfs_revision": revision}
        checks = backing_checks(reported, facts_request, os.getuid(), os.getgid(), backend)
        # F03 verifies provenance before starting any native fixture. Verify
        # the script observed that same provenance when checking its backing.
        if not pefs:
            checks[CRYFS_CHECKS[1]] = checks.pop(CRYFS_CHECKS[0]) and checks[CRYFS_CHECKS[1]]
        for name in checks:
            case.check(name, checks[name] and not case.retained, exit_value=result["exit"], log=result["published_log"],
                       failure_reason="timeout" if result["retained"] else "assertion")
        if metadata:
            case.check('pefs-create-profile-match', reported['facts'].get('pefs_create_profile') == params['profile'])
        package = installed_package_unchanged(state)
        case.add_evidence(backend + "-installed-source-final", package)
        case.check("installed-source-unchanged", package.get("bytes_match") is True and package.get("admin_owned") is True)
    finally:
        if reported.get("resources_restored") is True and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, backend + "-storage-after", cleanup=True)
            stable = after == before and not case.retained
            if stable:
                result, removal = admin("retire")
                retired = result["exit"] == 0 and removal == {"status": "removed", "removed": True} and not case.retained
                case.add_evidence(backend + "-fixture-retirement", removal)
        case.cleanup = "clean" if stable and retired else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": "freebsd-" + backend + "-fixture", "transaction": transaction, "reason": "protocol"})
    case.check("native-inventory-restored", stable)
    case.check("cleanup-complete", retired)
