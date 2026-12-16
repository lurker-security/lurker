"""Recheck the native package and the corrected UFS2 driver before D04."""

from .fedora_ufs2_recipe import fedora_ufs2_recipe
from .linux_install import native_action
from .linux_ufs_module import admit_corrected_ufs2_driver
from lurker_lab.suites.packages.rpm_existing import check_existing_rpm


def admit_fedora_ufs2(case, inputs, identity, state):
    case.guard()
    if (case.recipe != fedora_ufs2_recipe() or identity.host_id != "fedora"
            or identity.distribution != "fedora" or identity.system != "Linux"):
        raise ValueError("Fedora UFS2 admission requires its assigned native RPM case")
    if "verified_installation_lock" in state:
        check_existing_rpm(case, inputs, state, "installed-rpm-match")
        return admit_corrected_ufs2_driver(case, inputs)
    if state.get("package_transaction", {}).get("kind") != "rpm":
        raise ValueError("Fedora UFS2 requires the original RPM transaction")

    command, observed, code = native_action(case, inputs, identity, state, "probe")
    files = observed.get("files") or {}
    case.check(
        "installed-rpm-match",
        code == 0 and command["status"] == "completed" and not case.retained
        and observed.get("stage") == "installed" and observed.get("initial_restored") is False
        and observed.get("sha256") == state["installed"]["sha256"]
        and files.get("bytes_match") is True and files.get("admin_owned") is True,
        argv=command["argv"], exit_value=command["exit"],
        duration_ms=command["duration_ms"], log=command["published_log"],
    )

    return admit_corrected_ufs2_driver(case, inputs)
