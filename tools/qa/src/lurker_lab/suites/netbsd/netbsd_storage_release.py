"""Check that a closed NetBSD fixture no longer has native references."""

from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from .netbsd_cgd_chain import vnode_backing_identity
from .netbsd_guard import root_path
from .netbsd_storage import device_units
from .netbsd_zfs_backing import require_netbsd_zfs_export


def netbsd_storage_released(claim, chain, query):
    import grp
    import os
    root_path("/sbin/cgdconfig")
    root_path("/usr/sbin/vndconfig")
    for tool in ("/usr/bin/fstat", "/usr/bin/pmap"):
        gid = os.lstat(tool).st_gid
        if gid and grp.getgrgid(gid).gr_name != "kmem":
            raise ValueError("NetBSD process observer does not have the native kmem group")
        root_path(tool, file_gid=gid)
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
        if 'zfs' in chain:
            def output(argv):
                root_path(argv[0])
                result = query(argv)
                if result['exit'] != 0 or result['stderr']:
                    raise ValueError('Native NetBSD ZFS inventory is unavailable')
                return result['stdout']

            require_netbsd_zfs_export(chain['zfs']['pool'], output)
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
    processes = bsd_active_references(paths, query, "NetBSD", product_wide=False)
    if processes["processes"]:
        raise ValueError("NetBSD native processes still reference the closed fixture")
    return {"kernel_vnodes": 0, "kernel_cgd": 0, "process_references": 0,
            "vnode_units_examined": units, "observed_processes": processes["observed_processes"]}
