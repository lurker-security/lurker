"""Observe the installed DEB and corrected UFS2 driver before D02."""

from pathlib import Path

from lurker_lab.suites.packages.deb_install import native_action
from .debian_ufs2_recipe import debian_ufs2_recipe
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_ufs_module import admit_corrected_ufs2_driver


def admit_debian_ufs2(case, inputs, identity, state):
    case.guard()
    if (case.recipe != debian_ufs2_recipe()
            or (identity.system, identity.distribution, identity.host_id) != ("Linux", "debian", "debian")):
        raise ValueError("D02 requires its assigned native Debian package case")
    candidate, installed = state["candidate"], state["installed"]
    expected = f'ii \t{candidate["version"]}\t{candidate["architecture"]}\n'
    if "verified_installation_lock" in state:
        observation = installed_package_unchanged(state)
        command = case.operation("existing-deb-registration", ["/usr/bin/dpkg-query", "-W",
                                 "-f=${db:Status-Abbrev}\\t${Version}\\t${Architecture}\\n", "lurker"],
                                 inputs.source, inputs.environment, timeout_seconds=30)
        case.add_evidence("existing-deb-files", observation)
        case.check("installed-deb-match", command["exit"] == 0 and not case.retained
                   and Path(command["log"]).read_text() == expected
                   and observation["bytes_match"] is True and observation["admin_owned"] is True
                   and installed["sha256"] == candidate["sha256"] and installed["files"] == candidate["files"],
                   argv=command["argv"], exit_value=command["exit"], duration_ms=command["duration_ms"],
                   log=command["published_log"])
        return admit_corrected_ufs2_driver(case, inputs)
    transaction = state["package_transaction"]
    if (transaction["restored"] is not False or installed["files"] != candidate["files"]
            or installed["sha256"] != candidate["sha256"]):
        case.check("installed-deb-match", False)

    command, observed, _ = native_action(case, inputs, identity, state, "probe")
    files = observed.get("files") or {}
    registration = observed.get("registration") or {}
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
