"""Inspect the installed CLI's freshly created CGD sidecar while it is closed."""

import os
import secrets
import stat

from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .netbsd_cgd_metadata_recipe import SIDECAR_FIELDS
from .netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_fixture_case import StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_smoke import storage_leaf_matches
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


def observe_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        case.check(assertion, False, argv=result.get("argv", []), exit_value=result.get("exit"),
                   duration_ms=result.get("duration_ms", 0), log=result.get("published_log"),
                   failure_reason="timeout" if result.get("status") in {"timeout", "observer-timeout"} else "assertion")


def check_cgd_metadata(case, inputs, environment, binary, image):
    """Check the CLI report and backup. Keep the recovery data in the private work directory."""
    def command(label, action, *options):
        argv = [binary, action, "--method", "cgd", "--color=never", *options, image]
        result = case.private_operation(label, argv, case.work, environment, inputs, timeout_seconds=60)
        expected = case.recipe["parameters"]["private_diagnostics"][label]
        passed = (result["status"] == "completed" and result["exit"] == 0 and result["protocol_valid"] is True
                  and not case.retained and all(result["diagnostics"].get(name) is True for name in expected))
        case.check(label, passed, argv=argv, exit_value=result["exit"], duration_ms=result["duration_ms"],
                   log=result["published_log"],
                   failure_reason="timeout" if result["status"] in {"timeout", "observer-timeout"} else "assertion")

    command("cgd-metadata-dump", "metadataDump", "--json")
    backup = case.work / "cgd-recovery.json"
    if os.path.lexists(backup):
        raise ValueError("CGD metadata backup requires a new private path")
    try:
        command("cgd-metadata-backup", "metadataBackup", "--output", str(backup))
        try:
            info = backup.lstat()
            private = (info.st_mode == (stat.S_IFREG | 0o600) and info.st_uid == os.getuid()
                       and info.st_nlink == 1 and 0 < info.st_size <= 8192)
        except OSError:
            private = False
        case.check("cgd-private-backup", private)
        command("cgd-backup-check", "check", "--backup", str(backup))
    finally:
        if not case.retained:
            backup.unlink(missing_ok=True)


def netbsd_cgd_metadata_case(case, inputs, identity, package, owner):
    environment = private_environment(case, inputs)
    try:
        fixture = NetBSDStorageFixture(case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        case.block("setup", {"capability": "protected-os-python", "problem": "native-storage-authority-unavailable"})
    frontend = CliStorageFrontend(case, inputs, identity, package, environment, owner=owner)
    command, before = capture_storage(case, inputs, identity, environment, "storage-before")
    if case.retained:
        case.check("storage-inventory-readable", False, argv=command["argv"], exit_value=command["exit"],
                   duration_ms=command["duration_ms"], log=command["published_log"], failure_reason="timeout")
    if before.get("valid") is not True:
        case.block("setup", {"capability": "native-storage-inventory"})
    case.check("storage-inventory-readable", True)
    try:
        claim = observe_fixture(case, fixture, "prepare", "source-parent-admitted")["claim"]
        case.check("source-parent-admitted", claim["source"] is None and storage_leaf_matches(
            claim["source_parent"], claim["source_parent_identity"], identity.uid, os.getgid()))
        frontend.command("create", claim["image"], claim["mountpoint"], secrets.token_urlsafe(32).encode("ascii"))
        bound = observe_fixture(case, fixture, "bind-source", "created-source-owned")
        source = bound["claim"]["source"]
        sidecar = bound["claim"]["profile"]["sidecar"]
        case.check("created-source-owned", source["uid"] == identity.uid and source["gid"] == os.getgid()
                   and source["links"] == 1 and source["mode"] == 0o100600 and source["bytes"] == 536870912)
        case.check("cgd-sidecar-bound", sidecar["device"] == source["device"] and sidecar["inode"] != source["inode"]
                   and sidecar["uid"] == source["uid"] and sidecar["gid"] == source["gid"]
                   and sidecar["mode"] == 0o100600 and 0 < sidecar["size"] <= 4096)
        facts = sidecar["profile"]
        for name in SIDECAR_FIELDS:
            case.check("cgd-" + name.replace("_", "-"), facts.get(name))
        state = bound["state"]
        release = state["release"]
        case.check("closed-source-release", state["status"] == "closed" and state["next_phase"] == 0
                   and all(release[name] == 0 for name in ("kernel_vnodes", "kernel_cgd", "process_references")))
        check_cgd_metadata(case, inputs, environment, frontend.binary, claim["image"])
        try:
            observed = installed_package_unchanged(package)
        except (KeyError, OSError, TypeError, ValueError):
            observed = {}
        case.add_evidence("installed-source-final", observed)
        case.check("installed-source-unchanged", observed.get("bytes_match") is True and observed.get("admin_owned") is True)
    finally:
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, None, fixture, before)
    case.check("native-inventory-restored", cleanup["inventory_restored"])
    case.check("cleanup-complete", cleanup["clean"])
