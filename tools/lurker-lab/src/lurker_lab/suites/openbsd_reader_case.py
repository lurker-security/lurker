"""Connect verified OpenBSD reader evidence to the installed suite case."""

import hashlib
import os
from pathlib import Path
import platform

from lurker_lab.common.records import json_bytes, read_json, sha256_file
from .bundles import load_json
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .openbsd_guard import administrator_python, root_path
from .openbsd_reader_admin import BACKEND, CLI, administrator_source, bounded_regular_file
from .openbsd_reader_recipe import READER_TOOLS, openbsd_reader_recipe
from .reader_seeds import BUNDLE_SHA256, seed_lock
from .storage_inventory import capture_storage


def reader_observations(observed, request, lock):
    if not isinstance(observed, dict):
        observed = {}
    record = observed.get("record", {})
    if not isinstance(record, dict):
        record = {}
    filesystem = request["filesystem"]
    seed = lock["seeds"][filesystem]
    hashes = {name: value["sha256"] for name, value in lock["payloads"].items()}
    opened = record.get("cli_mount_0")
    closed = record.get("cli_unmount_0")
    refused = record.get("create_refused")
    extent = record.get("reader_extent")
    matched = (observed.get("status") == "observed" and record.get("filesystem") == filesystem
               and record.get("commit") == request["product_commit"] and record.get("backend") == "veracrypt"
               and record.get("binary_sha256") == request["cli_sha256"]
               and record.get("backend_sha256") == request["backend_sha256"]
               and json_bytes(record.get("seed")) == json_bytes({"bytes": seed["bytes"], "sha256": seed["sha256"]}))
    extent_matches = (isinstance(extent, dict) and set(extent) == {"offset", "bytes", "image_bytes"}
                      and all(type(value) is int for value in extent.values())
                      and extent["offset"] == 32768 and seed["bytes"] <= extent["bytes"]
                      and extent["offset"] + extent["bytes"] == extent["image_bytes"])
    return {
        "native-reader-open": (matched and extent_matches and record.get("native_reader") == "passed"
                               and json_bytes(opened) == json_bytes({"exit_code": 0, "prompts": 1, "timed_out": False})
                               and record.get("readonly_observed_0") is True),
        "reader-payload-matches": record.get("native_reader_sha256") == record.get("observed_sha256_0") == hashes,
        "reader-write-refused": record.get("write_refused_0") in ("EROFS", "EACCES", "EPERM"),
        "reader-closed": (json_bytes(closed) == json_bytes({"exit_code": 0, "prompts": 0, "timed_out": False})
                          and record.get("mount_remaining") is False),
        "seed-preserved": observed.get("seed_preserved") is True,
        "reader-create-refused": (isinstance(refused, dict) and type(refused.get("exit")) is int and refused["exit"] > 0
                                  and refused.get("target_absent") is True),
    }


def openbsd_reader_case(case, inputs, identity, state, archive, owner):
    params = case.recipe["parameters"]
    filesystem = params["reader_seed"]
    expected = openbsd_reader_recipe(filesystem, case.recipe["id"])
    case.guard()
    if (case.recipe != expected or case.planned["key"] != expected["key"] or identity.host_id != "openbsd"
            or identity.system != "OpenBSD" or platform.system() != "OpenBSD"
            or identity.uid <= 0 or identity.uid != os.getuid() or identity.uid != os.geteuid()):
        raise ValueError("reader import requires its assigned native OpenBSD recipe")
    archive = Path(archive)
    fixture = read_json(archive / "fixtures.json")["reader_seeds"]
    if fixture["available"] is not True:
        case.block("setup", {"capability": "reader-seed-bundle", "problem": fixture["problem"]})
    bundle = archive / fixture["path"]
    if fixture["sha256"] != BUNDLE_SHA256 or sha256_file(bundle) != BUNDLE_SHA256:
        raise ValueError("reader seed archive differs from the frozen case input")
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("reader program archive differs from the frozen suite")
    try:
        reader = root_path(Path(READER_TOOLS[filesystem]).resolve(strict=True), single=True)
        if not os.access(reader, os.X_OK):
            raise ValueError("reader is not executable")
        sudo = root_path(identity.sudo, single=True)
        python = administrator_python()
    except (OSError, ValueError):
        case.block("setup", {"capability": "native-reader-tool", "path": READER_TOOLS[filesystem]})
    if installed_candidate(case, state) != CLI:
        raise ValueError("reader CLI does not match the native package layout")
    files = state["installed"]["files"]
    transaction = hashlib.sha256((case.plan_sha256 + "/" + case.planned["key"]).encode()).hexdigest()[:32]
    request = {"owner": owner, "transaction": transaction, "filesystem": filesystem,
               "try_create": params["try_create"], "product_commit": inputs.product["commit"],
               "tools": str(inputs.tools_archive), "tools_sha256": inputs.tools_sha256, "bundle": str(bundle),
               "cli_sha256": files[CLI.lstrip("/")]["sha256"], "backend_sha256": files[BACKEND.lstrip("/")]["sha256"]}
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, "reader-storage-before")
    if before.get("valid") is not True and not case.retained:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)
    argv = [str(sudo), "-n", "--", python, "-I", "-S", "-B", "-c", administrator_source()]

    def admin(action):
        execute = case.operation if action == "run" else case.cleanup_operation
        result = execute("reader-" + action, argv, case.work, environment,
                         control_input=json_bytes(request | {"action": action}))
        try:
            record = load_json(bounded_regular_file(result["log"], 65536))
        except (OSError, ValueError, KeyError, TypeError):
            record = {}
        return result, record if isinstance(record, dict) and result["exit"] == 0 else {}

    observed, stable, retired = {}, False, False
    case.cleanup = "unknown"
    try:
        result, observed = admin("run")
        case.add_evidence("native-reader-result", observed)
        checks = reader_observations(observed, request, load_json(seed_lock()))
        case.check("native-reader-open", checks["native-reader-open"] and not case.retained, exit_value=result["exit"],
                   log=result["published_log"], failure_reason="timeout" if result["retained"] else "assertion")
        for name in ("reader-payload-matches", "reader-write-refused", "reader-closed", "seed-preserved"):
            case.check(name, checks[name])
        if params["try_create"]:
            case.check("reader-create-refused", checks["reader-create-refused"])
        case.check("reader-command-completed", type(observed.get("exit")) is int and observed["exit"] == 0)
        package = installed_package_unchanged(state)
        case.add_evidence("reader-installed-source-final", package)
        case.check("installed-source-unchanged", package.get("bytes_match") is True and package.get("admin_owned") is True)
    finally:
        record = observed.get("record")
        if isinstance(record, dict) and record.get("mount_remaining") is False and not case.retained:
            _, after = capture_storage(case, inputs, identity, environment, "reader-storage-after", cleanup=True)
            stable = after == before and not case.retained
            if stable:
                command, removal = admin("retire")
                retired = (command["exit"] == 0 and removal == {"status": "removed", "removed": True}
                           and not case.retained)
                case.add_evidence("reader-fixture-retirement", removal)
        case.cleanup = "clean" if stable and retired else "retained"
        if case.cleanup == "retained":
            case.retained.append({"kind": "openbsd-reader-fixture", "transaction": transaction, "reason": "protocol"})
    case.check("native-inventory-restored", stable and not case.retained)
    case.check("cleanup-complete", retired)
