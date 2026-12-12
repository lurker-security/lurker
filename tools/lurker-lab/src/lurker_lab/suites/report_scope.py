"""Report the complete suite even when the qualification gate is still closed."""

from lurker_lab.common.inventory import HOST_IDS
from .bundles import load_json
from .desktop_recipe import macos_desktop_recipe
from .operations import supported_operations
from .qualification_candidates import qualification_candidates
from .qualification_scope import (metadata_scope_keys, reboot_scope_keys, refusal_scope_keys,
                                  storage_scope_keys)
from .reboot_policy import PLATFORM_REBOOT_KEYS
from .rendering import report_asset


def report_labels():
    return load_json(report_asset("report-labels.json"))


def report_scope():
    # The lock digest affects build assertions, never the identity of a case.
    operations = {host: supported_operations(host) for host in HOST_IDS}
    _, candidates = qualification_candidates("0" * 64, operations)
    scope = {row["key"]: "Registered" for row in candidates}
    for host in HOST_IDS:
        for expand in (storage_scope_keys, refusal_scope_keys, metadata_scope_keys, reboot_scope_keys):
            for key in expand(host):
                scope.setdefault(key, "Planned")
    for key in PLATFORM_REBOOT_KEYS.values():
        scope.setdefault(key, "Planned")
    for procedure in ("macos/R06", "macos/S06"):
        if not any(key.startswith(procedure + "/") for key in scope):
            scope[procedure] = "Planned"
    usb = set(storage_scope_keys("macos", mac_usb_assigned=True)) - set(storage_scope_keys("macos"))
    for key in usb:
        scope.setdefault(key, "Optional")
    scope.setdefault(macos_desktop_recipe("macos")["key"], "Pilot only")
    return dict(sorted(scope.items()))
