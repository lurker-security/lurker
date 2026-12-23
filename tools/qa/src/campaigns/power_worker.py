"""Run the native workload and resume only with the original acknowledgement."""

import os

from lurker_lab.common.records import bounded_regular_file, load_json
from .campaign_assets import stage_scripts
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .power_campaign import power_recipe


def run_power(case, context, *, checkpoint=None, result=None):
    identity, inputs, state = context["identity"], context["inputs"], context["state"]
    if (case.recipe != power_recipe(identity.host_id) or context["allow_hardware_stress_tests"] is not True
            or not 0 < identity.uid == os.getuid() == os.geteuid()):
        raise ValueError("power campaign requires its assigned disposable target")
    recovering = checkpoint is not None
    identifier = case.plan["round"]
    if recovering:
        case.add_evidence("power-event", result)
        if result["status"] == "BLOCKED":
            case.cleanup = "retained"
            case.block("setup", {"capability": "external-power-cut", "reason": result["reason"]})
        case.check("external-power-cut", result["status"] == "PASS")
    cli = installed_candidate(case, state, after_reboot=recovering)
    digest = state["installed"]["files"][cli.lstrip("/")]["sha256"]
    env = private_environment(case, inputs, after_reboot=recovering)
    stage_scripts(inputs, case.work, "dragonfly-platform", ("test-backends.py",))
    script = stage_scripts(inputs, case.work, "power", ("powerloss_case.py", "powerloss_workload.py"))
    prefix = [] if identity.system == "Linux" else [identity.sudo, "-n", "--"]
    phase = "recover" if recovering else "prepare"
    expected = checkpoint["request"]["ready"]["sha256"] if recovering else "-"
    argv = [*prefix, inputs.tools["python"], "-ISB", str(script), phase, identifier, cli, digest,
            case.recipe["parameters"]["backend"], expected]
    case.cleanup = "unknown"
    command = case.operation("power-" + phase, argv, case.work, env, timeout_seconds=1500)
    detail = dict(argv=argv, exit_value=command["exit"], duration_ms=command["duration_ms"], log=command["published_log"])
    if case.retained or command["status"] == "timeout":
        case.check("normal-reopen" if recovering else "create-vault", False, failure_reason="timeout", **detail)
    report = load_json(bounded_regular_file(command["log"], 32 * 1024**2))
    if command["exit"] != 0 or report["phase"] != phase or report["run"] != identifier:
        raise ValueError("unexpected native power-loss result")
    case.add_evidence("power-" + phase, {k: v for k, v in report.items() if k != "commands"})

    def completed(action):
        observed = report["commands"][action]
        return observed["exit_code"] == 0 and observed["timed_out"] is False

    mounted = report.get("mounted") is True
    if not recovering:
        case.check("create-vault", completed("create"), **detail)
        case.check("mount-vault", completed("mount") and mounted, **detail)
        case.check("durable-acknowledgement", report["ready"]["run"] == identifier, **detail)
        raise RebootCasePending({"round": identifier, "pid": report["pid"], "ready": report["ready"]})
    close_action = "unmount" if case.recipe["parameters"]["backend"] == "gocryptfs" else "close"
    closed = report.get("closed") is True and completed(close_action)
    case.cleanup = "clean" if closed else "retained"
    case.check("normal-reopen", completed("mount") and mounted, **detail)
    file, database = report["readback"]["file"], report["readback"]["sqlite"]
    case.check("durable-file", file["status"] == "passed" and file["sha256"] == expected, **detail)
    case.check("sqlite-integrity-and-rows", database["status"] == "passed" and database["integrity"] == ["ok"]
               and database["row_ids"] == [1] and database["row_sha256"] == expected, **detail)
    case.check("normal-close", closed, **detail)
    installed = installed_package_unchanged(state)
    case.add_evidence("power-installed-final", installed)
    case.check("installed-source-unchanged", installed.get("bytes_match") is True and installed.get("admin_owned") is True)
