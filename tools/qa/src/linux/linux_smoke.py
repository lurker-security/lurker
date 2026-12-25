"""Exercise the installed Linux CLI without changing native storage."""

from lurker_lab.suites.interfaces.cli_smoke import check_commands
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from .linux_state import storage_state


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
    check_commands(case, binary, environment)
    try:
        after = storage_state()
    except (OSError, ValueError) as error:
        after = {"valid": False, "error": str(error)}
    case.add_evidence("storage-after", after)
    case.check("storage-unchanged", after == before)
    case.cleanup = "clean"
