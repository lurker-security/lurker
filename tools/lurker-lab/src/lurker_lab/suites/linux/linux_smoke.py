"""Exercise the installed Linux CLI without changing native storage."""

from pathlib import Path
import re

from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from .linux_state import storage_state


def help_commands(content):
    visible = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", content)
    return sorted(set(re.findall(r"(?:^|\s)(?:[^\s]*[/])?lurker\s+(create|mount|unmount|encrypt|decrypt)\b", visible)))


def cli_smoke(case, inputs, identity, state):
    if identity.system != "Linux":
        raise ValueError("this smoke adapter requires native Linux observations")
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    try:
        before = storage_state()
    except (OSError, ValueError) as error:
        case.block("setup", {"capability": "native-storage-inventory", "error": str(error)})
    case.add_evidence("storage-before", before)
    result = case.command("help-exit", [binary, "--help"], case.work, environment)
    case.check("help-subcommands", help_commands(Path(result["log"]).read_text()))
    result = case.operation("unknown-command", [binary, case.recipe["parameters"]["unknown"]], case.work, environment)
    case.check("unknown-completed", result["status"] == "completed", argv=result["argv"], exit_value=result["exit"],
               duration_ms=result["duration_ms"], log=result["published_log"])
    case.check("unknown-exit", result["exit"])
    try:
        after = storage_state()
    except (OSError, ValueError) as error:
        after = {"valid": False, "error": str(error)}
    case.add_evidence("storage-after", after)
    case.check("storage-unchanged", after == before)
    case.cleanup = "clean"
