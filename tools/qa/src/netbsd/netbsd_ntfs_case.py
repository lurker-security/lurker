"""Run N03 with the installed CLI and the original NetBSD native fixture."""

import os
from pathlib import Path
import re
import secrets

from lurker_lab.suites.packages.installed import private_environment
from .netbsd_cryfs_backing_close import close_cryfs_backing
from .netbsd_cryfs_namespace import cryfs_namespace
from .netbsd_fixture_case import NetBSDStorageFixture
from .netbsd_guard import root_path
from .netbsd_ntfs_access import ntfs_access
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_fixture_case import StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


def admit_ntfs(case, environment):
    minimum = 4194304
    tools = ("/sbin/sysctl", "/usr/pkg/bin/ntfs-3g", "/usr/pkg/sbin/mkntfs")
    missing = []
    for path in tools:
        try:
            if not root_path(path).stat().st_mode & 0o111:
                missing.append(path)
        except (OSError, ValueError):
            missing.append(path)
    if missing:
        case.block("setup", {"capability": "netbsd-ntfs-tools", "unavailable": missing})
    observed = case.operation("ntfs-socket-buffer", [tools[0], "-n", "kern.sbmax"], case.work,
                              environment, timeout_seconds=30)
    with Path(observed["log"]).open("rb") as stream:
        output = stream.read(32)
    valid = observed["status"] == "completed" and observed["exit"] == 0 and not case.retained
    parsed = re.fullmatch(rb"[0-9]{1,18}\n", output) if valid else None
    size = int(output) if parsed is not None else None
    if valid and (size is None or size < minimum):
        case.block("setup", {"capability": "kern.sbmax", "observed_bytes": size, "minimum_bytes": minimum})
    case.check("ntfs-prerequisites-ready", valid and size is not None and size >= minimum,
               argv=observed["argv"], exit_value=observed["exit"], duration_ms=observed["duration_ms"],
               log=observed["published_log"], failure_reason="timeout" if observed["status"] == "timeout" else "assertion")


def netbsd_ntfs_case(case, inputs, identity, state, archive, owner):
    environment = private_environment(case, inputs)
    cli = CliStorageFrontend(case, inputs, identity, state, environment, owner=owner)
    admit_ntfs(case, environment)
    namespace = case.recipe["id"] == "N04"
    payloads = prepare_storage_case_inputs(case, archive) if namespace else None
    _, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if not before.get("valid") and not case.retained:
        case.block("setup", {"capability": "native-netbsd-storage-inventory"})
    case.check("storage-inventory-readable", before.get("valid") is True and not case.retained)
    try:
        fixture = NetBSDStorageFixture(case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        if case.retained:
            case.check("fixture-admitted", False, failure_reason="timeout")
        case.block("setup", {"capability": "native-netbsd-storage-observer"})

    def observe(action, assertion):
        try:
            return fixture.call(action)
        except StorageFixtureFailure as error:
            result = error.result
            case.check(assertion, False, argv=result["argv"], exit_value=result["exit"],
                       duration_ms=result["duration_ms"], log=result["published_log"],
                       failure_reason="timeout" if result["status"] == "timeout" else "assertion")

    password = None
    try:
        claim = observe("prepare", "fixture-admitted")["claim"]
        case.check("fixture-admitted", claim["gid"] == os.getgid() and claim["source"] is None)
        image, target = claim["image"], claim["mountpoint"]
        password = secrets.token_urlsafe(32).encode("ascii")
        cli.command("create", image, target, password)
        bound = observe("bind-source", "source-and-disklabel-verifier-match")["claim"]
        case.check("source-and-disklabel-verifier-match", bound["source"]["uid"] == identity.uid
                   and bound["source"]["gid"] == os.getgid()
                   and bound["profile"]["sidecar"]["profile"]["verification"] == "disklabel")
        cli.command("open-write", image, target, password)
        opened = observe("observe-open-write", "original-cgd-ntfs-mount")
        chain = opened["state"]["current_chain"]
        case.check("original-cgd-ntfs-mount", chain["source"] == bound["source"]
                   and chain["profile"] == bound["profile"] and chain["ntfs"]["type"] == "ntfs"
                   and chain["ntfs"]["within_slice"] is True)
        if namespace:
            cryfs_namespace(case, inputs, cli, fixture, payloads)
            close_cryfs_backing(case, cli, fixture, image, target)
        else:
            try:
                with fixture.mount_guard() as guard:
                    access = ntfs_access(guard, identity.uid, claim["gid"])
            except (OSError, ValueError, KeyError, AttributeError) as error:
                access = {"error_type": type(error).__name__}
            case.add_evidence("ntfs-access", access)
            case.check("ntfs-fixed-owner-mode", access.get("fixed_owner_mode") is True)
            case.check("ntfs-named-acl-unsupported", access.get("acl_unsupported") is True)
            cli.command("close-write", image, target)
        closed = observe("observe-close-write", "native-resources-released")
        case.check("native-resources-released", all(closed["state"]["release"][name] == 0
                                                    for name in ("kernel_cgd", "kernel_vnodes", "process_references")))
    finally:
        password = None
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, cli, fixture, before)
    case.check("native-inventory-restored", cleanup["inventory_restored"])
    case.check("cleanup-complete", cleanup["clean"])
