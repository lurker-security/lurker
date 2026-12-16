"""Exercise the admitted FreeBSD CLI against native mount and GEOM snapshots."""

from pathlib import Path
from xml.etree.ElementTree import ParseError

from lurker_lab.common.records import read_json, sha256_file
from .freebsd_state import parse_geom
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.linux.linux_smoke import help_commands
from lurker_lab.suites.schema import fields


def capture_state(case, inputs, identity, environment, label):
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("native storage observer differs from the frozen suite archive")
    output = case.work / (label + ".json")
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.freebsd.freebsd_state import main;raise SystemExit(main())"
    argv = [inputs.tools["python"], "-I", "-B", "-c", code, str(inputs.tools_archive), "--sudo", identity.sudo, "--output", str(output)]
    command = case.operation(label, argv, case.work, environment, timeout_seconds=30)
    try:
        observed = read_json(output)
        if command["exit"] != 0 or type(observed.get("schema")) is not int or observed["schema"] != 1 or observed.get("valid") is not True:
            observed = {"valid": False, "error": observed.get("error", "native storage observation failed")}
        else:
            fields(observed, "schema valid mounts geom")
            if not isinstance(observed["mounts"], list) or not observed["mounts"]:
                raise ValueError("native storage observation has no mounts")
            for row in observed["mounts"]:
                fields(row, "source target type flags dump pass")
                if (not all(isinstance(row[key], str) and row[key] for key in ("source", "target", "type"))
                        or not row["target"].startswith("/") or not isinstance(row["flags"], list)
                        or not all(isinstance(flag, str) and flag for flag in row["flags"])
                        or any(type(row[key]) is not int or row[key] < 0 for key in ("dump", "pass"))):
                    raise ValueError("native mount observation is malformed")
            if parse_geom(observed["geom"]["xml"].encode("utf-8")) != observed["geom"]:
                raise ValueError("native GEOM observation has a different content identity")
    except (OSError, ValueError, TypeError, AttributeError, KeyError, ParseError):
        observed = {"valid": False, "error": "native storage observation is missing or malformed"}
    case.add_evidence(label, observed)
    return command, observed


def exercise_cli(case, inputs, state, capture):
    """Run the fixed CLI sequence with the native storage observer."""
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    command, before = capture(case, inputs, environment, "storage-before")
    if case.retained:
        case.check("storage-inventory-readable", False, argv=command["argv"], exit_value=command["exit"],
                   duration_ms=command["duration_ms"], log=command["published_log"], failure_reason="timeout")
    if before["valid"] is not True:
        case.block("setup", {"capability": "native-storage-inventory", "error": before["error"]})
    case.check("storage-inventory-readable", True)
    result = case.command("help-exit", [binary, "--help"], case.work, environment)
    case.check("help-subcommands", help_commands(Path(result["log"]).read_text()))
    result = case.operation("unknown-command", [binary, case.recipe["parameters"]["unknown"]], case.work, environment)
    case.check("unknown-completed", result["status"] == "completed", argv=result["argv"], exit_value=result["exit"],
               duration_ms=result["duration_ms"], log=result["published_log"])
    case.check("unknown-exit", result["exit"])
    command, after = capture(case, inputs, environment, "storage-after")
    case.check("storage-unchanged", after == before and not case.retained, argv=command["argv"], exit_value=command["exit"],
               duration_ms=command["duration_ms"], log=command["published_log"],
               failure_reason="timeout" if case.retained else "assertion")
    case.cleanup = "clean"


def cli_smoke(case, inputs, identity, state):
    if identity.system != "FreeBSD":
        raise ValueError("this smoke adapter requires native FreeBSD observations")
    return exercise_cli(case, inputs, state, lambda current, build, environment, label:
                        capture_state(current, build, identity, environment, label))
