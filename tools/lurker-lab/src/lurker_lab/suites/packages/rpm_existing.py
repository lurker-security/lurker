"""Observe an administrator-owned RPM installed before the current run."""

from pathlib import Path

from .installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from .rpm_program import HEADER_QUERY, RPM, RPM_DB, RPM_MACROS, RPM_RC, header_inventory


def check_existing_rpm(case, inputs, state, assertion):
    candidate = state["candidate"]
    for path in (RPM, RPM_RC, RPM_MACROS):
        administrator_file(path)
    root_path(RPM_DB, True)
    argv = [RPM, "--rcfile", RPM_RC, "--macros", RPM_MACROS, "--dbpath", RPM_DB, "-q", "--qf", HEADER_QUERY, "lurker"]
    command = case.operation("existing-rpm-header", argv, inputs.source, inputs.environment, timeout_seconds=30)
    installed = installed_package_unchanged(state)
    valid = False
    if command["exit"] == 0 and not case.retained:
        try:
            header = Path(command["log"])
            if header.stat().st_size > 64 * 1024**2:
                raise ValueError("native RPM header exceeds its byte limit")
            header_inventory(header.read_text(), candidate["files"], candidate["version"], candidate["architecture"])
            valid = installed["bytes_match"] and installed["admin_owned"]
        except (OSError, ValueError):
            pass
    case.add_evidence("existing-rpm-installed-files", installed)
    case.check(assertion, valid, argv=command["argv"], exit_value=command["exit"],
               duration_ms=command["duration_ms"], log=command["published_log"],
               failure_reason="timeout" if command["status"] == "timeout" else "assertion")
