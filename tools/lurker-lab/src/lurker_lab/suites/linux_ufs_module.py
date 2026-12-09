"""Record the selected UFS module and verify the loaded source version."""

import os
from pathlib import Path
import platform

from lurker_lab.environment.linux_kernel import module


def read_ufs_module(identity, *, require_loaded=False):
    """Read driver evidence without loading a module or testing write support."""
    if identity.system != "Linux" or platform.system() != "Linux" or platform.release() != identity.release:
        raise ValueError("UFS evidence requires the assigned running Linux kernel")
    paths = (Path("/usr/sbin/modinfo"), Path("/sbin/modinfo"), Path("/usr/bin/modinfo"))
    modinfo = next((path for path in paths if path.is_file() and os.access(path, os.X_OK)), None)
    record = module("ufs", identity.release, modinfo)
    selected = record["observed"]
    matching_loaded = (
        selected["loaded"] is True
        and bool(selected.get("srcversion"))
        and selected.get("loaded_srcversion") == selected["srcversion"]
    )
    module_selected = record["status"] == "ready" and "sha256" in selected
    return {
        "boot": identity.boot,
        "kernel": identity.release,
        "module": selected,
        "loaded_source_matches": matching_loaded,
        "ready": module_selected and (not require_loaded or matching_loaded),
    }
