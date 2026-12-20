"""Record the first NTFS close and keep any later cleanup result separate."""

from lurker_lab.suites.cases import CaseFailed
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged


def close_cryfs_backing(case, cli, fixture, image, target):
    if (case.recipe["id"] != "N04" or case.retained or fixture.uncertain
            or cli.last_dispatched != "open-write" or cli.next_action != 2 or cli.binding != (image, target)):
        raise ValueError("First backing close requires the original N04 CGD/NTFS open")
    original = installed_package_unchanged(cli.state)
    case.check("backing-close-installed-source", original.get("bytes_match") is True and original.get("admin_owned") is True)
    with fixture.mount_guard():
        pass
    argv = cli.command_argv("close-write", image, target)
    cli.last_dispatched = "close-write"
    result = case.private_terminal_operation("first-backing-close", argv, case.work, cli.environment, cli.inputs,
                                             [], [], timeout_seconds=300)
    completed = result["status"] == "completed" and result["protocol_valid"] is True and not case.retained
    observed_busy = completed and result["exit"] > 0 and result["diagnostics"].get("device-busy") is True
    case.add_evidence("first-backing-close-result", {"exit": result["exit"], "completed": completed,
                                                    "native_busy_diagnostic": observed_busy})
    try:
        case.check("first-normal-backing-close", completed and result["exit"] == 0,
                   argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"],
                   log=result["published_log"], failure_reason="timeout" if result["status"] == "timeout" else "assertion")
    except CaseFailed:
        if not observed_busy:
            raise
        recovery = {"attempted": False, "released": False}
        try:
            with fixture.mount_guard():
                pass
            observed = installed_package_unchanged(cli.state)
            if observed.get("bytes_match") is True and observed.get("admin_owned") is True:
                recovery["attempted"] = True
                retried = case.cleanup_private_terminal_operation("retry-backing-close", argv, case.work, cli.environment,
                                                                  cli.inputs, timeout_seconds=300)
                recovery["exit"] = retried["exit"]
                if (retried["status"] == "completed" and retried["exit"] == 0
                        and retried["protocol_valid"] is True and not case.retained):
                    released = fixture.call("observe-close-write", cleanup=True)
                    recovery["released"] = released["state"]["status"] == "closed"
        except (OSError, ValueError, KeyError, TypeError) as error:
            recovery["error_type"] = type(error).__name__
        case.add_evidence("backing-close-cleanup-observation", recovery)
        raise
