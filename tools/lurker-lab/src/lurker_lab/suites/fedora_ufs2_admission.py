"""Recheck the native package and the corrected UFS2 driver before D04."""

from lurker_lab.environment.protected_install import observe_installation
from .fedora_ufs2_recipe import fedora_ufs2_recipe
from .linux_install import native_action
from .schema import digest


DRIVER_CAPABILITY = "host.linux-ufs2"
DRIVER_IDENTITY_FIELDS = ("role", "path", "manifest", "artifact", "sha256")


def admit_fedora_ufs2(case, inputs, identity, state):
    case.guard()
    if (case.recipe != fedora_ufs2_recipe() or identity.host_id != "fedora"
            or identity.distribution != "fedora" or identity.system != "Linux"):
        raise ValueError("Fedora UFS2 admission requires its assigned native RPM case")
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

    expected = (inputs.native_providers or {}).get(DRIVER_CAPABILITY, {}).get("installation")
    try:
        current = observe_installation("linux-ufs2", "fuse-ufs")
        if current is None or expected is None:
            raise ValueError("corrected driver lacks its protected setup record")
        if any(current[name] != expected[name] for name in DRIVER_IDENTITY_FIELDS):
            raise ValueError("corrected driver changed since setup")
        if current["role"] != "linux-ufs2" or current["path"] != "/usr/local/bin/fuse-ufs":
            raise ValueError("corrected driver is outside its assigned installation")
        driver_sha256 = digest(current["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.block("setup", {"capability": DRIVER_CAPABILITY, "problem": str(error)})
    case.add_evidence("corrected-ufs2-driver", {name: current[name] for name in DRIVER_IDENTITY_FIELDS})
    case.check("corrected-ufs2-driver-match", True)
    return driver_sha256
