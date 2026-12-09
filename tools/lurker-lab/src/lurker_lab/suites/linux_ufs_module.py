"""Record the selected UFS module and verify the loaded source version."""

import os
from pathlib import Path
import platform
import shutil

from lurker_lab.common.records import sha256_file
from lurker_lab.environment.linux_kernel import module
from lurker_lab.environment.protected_install import observe_installation, trusted_path

from .schema import digest


DRIVER_CAPABILITY = "host.linux-ufs2"


def admit_corrected_ufs2_driver(case, inputs):
    fields = ("role", "path", "manifest", "artifact", "sha256")
    expected = (inputs.native_providers or {}).get(DRIVER_CAPABILITY, {}).get("installation")
    try:
        current = observe_installation("linux-ufs2", "fuse-ufs")
        if current is None or expected is None:
            raise ValueError("corrected driver lacks its protected setup record")
        if any(current[name] != expected[name] for name in fields):
            raise ValueError("corrected driver changed since setup")
        if current["role"] != "linux-ufs2" or current["path"] != "/usr/local/bin/fuse-ufs":
            raise ValueError("corrected driver is outside its assigned installation")
        driver_sha256 = digest(current["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.block("setup", {"capability": DRIVER_CAPABILITY, "problem": str(error)})
    case.add_evidence("corrected-ufs2-driver", {name: current[name] for name in fields})
    case.check("corrected-ufs2-driver-match", True)
    return driver_sha256


def read_ufs_formatter(environment):
    """Observe the exact native formatter found on the installed CLI's path."""
    value = shutil.which("makefs-freebsd", path=environment.get("PATH", ""))
    if value is None:
        return {"ready": False, "problem": "makefs-freebsd is absent from PATH"}
    path = Path(value)
    try:
        if not path.is_absolute():
            raise ValueError("makefs-freebsd is not an absolute path")
        trusted_path(path)
        path = path.resolve(strict=True)
        if not path.is_file():
            raise ValueError("makefs-freebsd is not a regular file")
        return {"ready": True, "path": str(path), "sha256": sha256_file(path)}
    except (OSError, ValueError) as error:
        return {"ready": False, "problem": str(error)}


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
