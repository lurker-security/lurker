"""Check that a closed NetBSD fixture no longer has native references."""

from .bsd_vnodes import bsd_active_references
from .netbsd_cgd_chain import vnode_backing_identity
from .netbsd_guard import root_path
from .netbsd_storage import device_units


def netbsd_storage_released(claim, chain, query):
    root_path("/sbin/cgdconfig")
    root_path("/usr/sbin/vndconfig")
    root_path("/usr/bin/fstat")
    root_path("/usr/bin/pmap")
    root_path("/bin/ps")

    def configured(program, unit):
        result = query([program, "-l", unit])
        output = result["stdout"]
        if (result["exit"] != 0 or result["stderr"] or output.count("\n") != 1
                or not output.endswith("\n") or not output.startswith(unit + ": ")):
            raise ValueError("Native NetBSD device retirement observation is unavailable")
        return output != unit + ": not in use\n"

    if chain is not None:
        if (configured("/sbin/cgdconfig", chain["cgd"]["unit"])
                or configured("/usr/sbin/vndconfig", chain["cgd"]["backing"]["unit"])):
            raise ValueError("Original NetBSD CGD or vnode disk remains configured")
    units = device_units("vnd")
    source = claim["source"]
    for unit in units:
        if configured("/usr/sbin/vndconfig", unit):
            current = vnode_backing_identity(unit)
            if source is not None and (current["source_device"], current["source_inode"]) == (source["device"], source["inode"]):
                raise ValueError("NetBSD vnode disk still references the fixture image")
    if device_units("vnd") != units:
        raise ValueError("NetBSD native vnode disk inventory changed during retirement")
    paths = [claim["source_parent"], claim["mountpoint"]]
    if source is not None:
        paths.extend([claim["image"], claim["image"] + ".cgdparams"])
    processes = bsd_active_references(paths, query, "NetBSD")
    if processes["processes"]:
        raise ValueError("NetBSD native processes still reference the closed fixture")
    return {"kernel_vnodes": 0, "kernel_cgd": 0, "process_references": 0,
            "vnode_units_examined": units, "observed_processes": processes["observed_processes"]}
