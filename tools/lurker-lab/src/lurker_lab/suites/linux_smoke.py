"""Exercise the installed Linux CLI without changing native storage."""

from pathlib import Path
import re

from .installed_files import observe_files
from .linux_state import storage_state


def installed_candidate(case, state):
    installed = state["installed"]
    if installed["path"] != "/usr/lib/lurker/bin/lurker":
        raise ValueError("installed Linux CLI differs from the admitted package layout")
    case.artifact_sha256 = installed["sha256"]
    observation = observe_files(installed["files"])
    case.add_evidence("installed-candidate", observation)
    case.check("installed-artifact-match", observation["bytes_match"] and observation["admin_owned"])
    return installed["path"]


def private_environment(case, inputs):
    home, temporary = case.work / "home", case.work / "tmp"
    home.mkdir(mode=0o700)
    temporary.mkdir(mode=0o700)
    return inputs.environment | {"HOME": str(home), "TMPDIR": str(temporary)}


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
