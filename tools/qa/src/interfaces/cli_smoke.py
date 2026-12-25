"""S01 commands shared by all native storage observers."""

from pathlib import Path
import re


def help_commands(content):
    visible = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", content)
    return sorted(re.findall(r"^  ([a-z][A-Za-z0-9]*)[ \t]{2,}\S", visible, flags=re.MULTILINE))


def check_commands(case, binary, environment):
    result = case.command("help-exit", [binary, "--help"], case.work, environment)
    case.check("help-subcommands", help_commands(Path(result["log"]).read_text()))
    result = case.operation("unknown-command", [binary, case.recipe["parameters"]["unknown"]], case.work, environment)
    case.check("unknown-completed", result["status"] == "completed", argv=result["argv"], exit_value=result["exit"],
               duration_ms=result["duration_ms"], log=result["published_log"])
    case.check("unknown-exit", result["exit"])
    case.check("unknown-diagnostic", Path(result["log"]).read_text(errors="replace").rstrip())
