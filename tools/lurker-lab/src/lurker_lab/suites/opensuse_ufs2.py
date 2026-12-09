"""Verify openSUSE D05 inputs against the native package and setup records."""

from pathlib import Path

from lurker_lab.environment.linux_kernel import module
from lurker_lab.environment.protected_install import observe_installation

from .linux_install import native_action


def verify_leap_rpm(case, inputs, identity, state):
    if (identity.host_id, identity.system, identity.distribution) != ("opensuse", "Linux", "opensuse-leap"):
        raise ValueError("D05 requires its native openSUSE Leap host")

    candidate, installed = state["candidate"], state["installed"]
    transaction, audit = state["package_transaction"], candidate["observation"]
    case.artifact_sha256 = candidate["sha256"]
    admitted = (
        transaction["kind"] == "rpm"
        and transaction["restored"] is False
        and candidate["distribution"] == audit["distribution"] == identity.distribution
        and candidate["architecture"] == audit["architecture"] == identity.arch
        and candidate["version"] == audit["version"]
        and candidate["sha256"] == audit["sha256"] == installed["sha256"]
        and candidate["files"] == audit["files"] == installed["files"]
        and audit["valid"] is True
    )
    if not admitted:
        case.check("leap-rpm-installed", False)
        return

    operation, observed, code = native_action(case, inputs, identity, state, "probe")
    files = observed.get("files") or {}
    case.check(
        "leap-rpm-installed",
        code == 0 and observed.get("stage") == "installed"
        and observed.get("initial_restored") is False
        and files.get("bytes_match") is True and files.get("admin_owned") is True,
        argv=operation["argv"], exit_value=operation["exit"],
        duration_ms=operation["duration_ms"], log=operation["published_log"],
        failure_reason="timeout" if operation["status"] == "timeout" else "assertion",
    )


def verify_ufs_drivers(case, identity, capabilities):
    frozen = {row["id"]: row for row in capabilities}
    selected = frozen.get("kernel.module.ufs", {})
    installed = frozen.get("host.linux-ufs2", {})
    for identifier, record in (("kernel.module.ufs", selected), ("host.linux-ufs2", installed)):
        if record.get("status") != "ready":
            case.block("setup", {"capability": identifier, "observed": record})

    modinfo = Path("/usr/sbin/modinfo")
    current = module("ufs", identity.release, modinfo)
    case.add_evidence("ufs-module-cohort", current)
    stable_fields = ("filename", "vermagic", "srcversion", "sha256", "builtin_inventory_sha256")
    original = selected["observed"]
    actual = current["observed"]
    same_module = (
        current["status"] == "ready"
        and type(original.get("filename")) is str
        and all(original.get(name) == actual.get(name) for name in stable_fields)
    )
    case.check("ufs-module-cohort-match", same_module)

    original_driver = installed["observed"].get("installation")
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
    case.check("corrected-ufs2-driver-match", same_driver)
    return current_driver["sha256"]
