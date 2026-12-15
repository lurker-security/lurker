"""Verify openSUSE D05 inputs against the native package and preflight records."""

from pathlib import Path

from lurker_lab.common.linux_kernel import module
from lurker_lab.common.recipes.component_proof import observe_installation

from .linux_install import native_action
from lurker_lab.suites.packages.rpm_existing import check_existing_rpm


def verify_leap_rpm(case, inputs, identity, state):
    if (identity.host_id, identity.system, identity.distribution) != ("opensuse", "Linux", "opensuse-leap"):
        raise ValueError("D05 requires its native openSUSE Leap host")

    candidate, installed = state["candidate"], state["installed"]
    if "verified_installation_lock" in state:
        case.artifact_sha256 = candidate["sha256"]
        check_existing_rpm(case, inputs, state, "leap-rpm-installed")
        return
    transaction = state["package_transaction"]
    audit = candidate.get("observation")
    case.artifact_sha256 = candidate["sha256"]
    admitted = (
        transaction["kind"] == "rpm"
        and transaction["restored"] is False
        and candidate["distribution"] == identity.distribution
        and candidate["architecture"] == identity.arch
        and candidate["sha256"] == installed["sha256"]
        and candidate["files"] == installed["files"]
    )
    # A saved package may lack the local builder's audit object. Its native
    # transaction still audits the protected RPM and probes the live installation.
    if audit is not None:
        admitted = admitted and audit["valid"] is True and all(
            candidate[name] == audit[name]
            for name in ("distribution", "architecture", "version", "sha256", "files")
        )
    if not admitted:
        case.check("leap-rpm-installed", False)
        return

    operation, observed, code = native_action(case, inputs, identity, state, "probe")
    files = observed.get("files") or {}
    case.check(
        "leap-rpm-installed",
        code == 0 and operation["status"] == "completed" and not case.retained
        and observed.get("stage") == "installed"
        and observed.get("initial_restored") is False
        and files.get("bytes_match") is True and files.get("admin_owned") is True,
        argv=operation["argv"], exit_value=operation["exit"],
        duration_ms=operation["duration_ms"], log=operation["published_log"],
        failure_reason="timeout" if operation["status"] == "timeout" else "assertion",
    )


def verify_ufs_drivers(case, identity, providers):
    original = providers.get("kernel.module.ufs", {})
    original_driver = providers.get("host.linux-ufs2", {}).get("installation")
    if not original:
        case.block("setup", {"capability": "kernel.module.ufs", "problem": "Missing ready preflight observation"})
    if not original_driver:
        case.block("setup", {"capability": "host.linux-ufs2", "problem": "Missing protected driver installation"})

    modinfo = original.get("modinfo")
    if modinfo not in ("/usr/sbin/modinfo", "/sbin/modinfo", "/usr/bin/modinfo"):
        case.block("setup", {"capability": "kernel.module.ufs", "problem": "Missing native modinfo path"})
    current = module("ufs", identity.release, Path(modinfo))
    case.add_evidence("ufs-module-cohort", current)
    stable_fields = ("filename", "vermagic", "srcversion", "sha256", "builtin_inventory_sha256")
    actual = current["observed"]
    same_module = (
        current["status"] == "ready"
        and type(original.get("filename")) is str
        and all(original.get(name) == actual.get(name) for name in stable_fields)
    )
    if not same_module:
        case.block("setup", {"capability": "kernel.module.ufs", "observed": current})
    case.check("ufs-module-cohort-match", True)

    try:
        current_driver = observe_installation("linux-ufs2", "fuse-ufs")
    except (OSError, ValueError, KeyError, TypeError):
        current_driver = None
    case.add_evidence("ufs2-driver-installation", {"observed": current_driver})
    fields = ("role", "path", "artifact", "sha256", "manifest")
    same_driver = (
        isinstance(original_driver, dict) and isinstance(current_driver, dict)
        and all(type(original_driver.get(name)) is str and original_driver[name] == current_driver.get(name)
                for name in fields)
    )
    if not same_driver:
        case.block("setup", {"capability": "host.linux-ufs2", "observed": current_driver})
    case.check("corrected-ufs2-driver-match", True)
    return current_driver["sha256"]
