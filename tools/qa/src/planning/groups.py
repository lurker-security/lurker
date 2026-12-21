"""Assign each product case to one group for selection and reports."""

from .catalog import LINUX
from .qualification_scope import DEFAULT_FILE_ROUTES


OPERATIONS = {"B05", "B06"}
GROUPS = {
    "cli-vault": "CLI · Vaults and reference filesystems",
    "cli-filesystem": "CLI · Other vault filesystems",
    "cli-directory": "CLI · Directory encryption",
    "cli-file": "CLI · File encryption",
    "cli-platform": "CLI · Platform features",
    "cli-options": "CLI · Actions, options and arguments",
    "cli-recovery": "CLI · Recovery, credentials and persistence",
    "desktop-ui": "Desktop · Windows, controls and rendering",
    "desktop-features": "Desktop · Features and interoperability",
    "desktop-helper": "Desktop · Helper integration",
}
SELECTIONS = set(GROUPS) | {"cli", "desktop"}


def case_group(key):
    host, identifier, backend, filesystem, role, _, _, frontend, *_ = key.split("/")
    if identifier in OPERATIONS:
        return "operations"
    if frontend in {"desktop", "cli-desktop-cli"}:
        return "desktop-ui" if identifier in {"S05", "S09", "L07"} else "desktop-features"
    if frontend == "helper":
        return "desktop-helper"
    if identifier.startswith("E"):
        return "cli-file"
    if identifier in {"A01", "A02", "S01", "S08", "V08"}:
        return "cli-options"
    if identifier.startswith(("L", "D", "M", "F", "N", "O", "Y")):
        return "cli-platform"
    if identifier.startswith(("R", "C")) or identifier == "V10":
        return "cli-recovery"
    if role == "backing":
        return "cli-directory"
    if identifier in {"V01", "V03"}:
        family = "linux" if host in LINUX else host
        if (backend, filesystem) not in DEFAULT_FILE_ROUTES[family]:
            return "cli-filesystem"
    return "cli-vault"


def matches_group(key, selected):
    group = case_group(key)
    return group in selected or group.split("-")[0] in selected
