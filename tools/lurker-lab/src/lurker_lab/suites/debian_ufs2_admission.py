"""Observe the installed DEB and corrected UFS2 driver before D02."""

from .deb_install import native_action
from .debian_ufs2_recipe import debian_ufs2_recipe
from .linux_ufs_module import admit_corrected_ufs2_driver


def admit_debian_ufs2(case, inputs, identity, state):
    case.guard()
    if (case.recipe != debian_ufs2_recipe()
            or (identity.system, identity.distribution, identity.host_id) != ("Linux", "debian", "debian")):
        raise ValueError("D02 requires its assigned native Debian package case")
    candidate, installed, transaction = (state[name] for name in ("candidate", "installed", "package_transaction"))
    if (transaction["restored"] is not False or installed["files"] != candidate["files"]
            or installed["sha256"] != candidate["sha256"]):
        case.check("installed-deb-match", False)

    command, observed, _ = native_action(case, inputs, identity, state, "probe")
    files = observed.get("files") or {}
    registration = observed.get("registration") or {}
    expected = f'ii \t{candidate["version"]}\t{candidate["architecture"]}\n'
    case.check(
        "installed-deb-match",
        command["exit"] == 0 and command["status"] == "completed" and not case.retained
        and observed.get("action") == "probe" and observed.get("transaction") == transaction["id"]
        and observed.get("candidate_processes") == []
        and files.get("bytes_match") is True and files.get("admin_owned") is True
        and registration.get("exit") == 0 and registration.get("stdout") == expected
        and registration.get("stderr") == "",
        argv=command["argv"], exit_value=command["exit"], duration_ms=command["duration_ms"],
        log=command["published_log"],
    )
    return admit_corrected_ufs2_driver(case, inputs)
