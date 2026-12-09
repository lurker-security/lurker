"""Observe the corrected Linux UFS2 driver on a case-owned LUKS mapper."""

from .linux_guard import root_path
from .linux_lease_admission import trusted_process_executable
from .linux_process_fds import linux_fdinfo, linux_process_descriptors
from .linux_process_identity import (
    decode_linux_process_stat,
    decode_linux_process_status,
    linux_proc_bytes,
    linux_process_boot,
    linux_process_identity,
    linux_process_stat,
)


def linux_ufs2_mapper_path(mounted, mapper):
    import re

    path = mapper["path"]
    name = mapper["name"]
    if (re.fullmatch(r"/dev/dm-[0-9]+", path) is None
            or re.fullmatch(r"[A-Za-z0-9_.+-]+", name) is None
            or name in {".", ".."}
            or mapper["readonly"] is not False or mounted["readonly"] is not False
            or mounted["mount_root"] != "/" or mounted["filesystem"] not in {"fuse", "fuse.ufs"}):
        raise ValueError("UFS2 observation requires the original writable FUSE mount and mapper")

    alias = "/dev/mapper/" + name
    # fuser's direct mount uses the driver's default FSName. In either route,
    # the live process must hold both the exact mapper and the FUSE channel.
    if mounted["source"] not in {alias, path, "fusefs"}:
        raise ValueError("UFS2 mount names a different source")
    return alias


def linux_ufs2_driver_arguments(raw, driver_path, aliases, mountpoint):
    import os

    if type(raw) is not bytes or len(raw) > 16384 or not raw.endswith(b"\x00"):
        return False
    arguments = raw[:-1].split(b"\x00")
    if len(arguments) != 5 or arguments[0] != os.fsencode(driver_path) or arguments[1] != b"-o":
        return False
    source = arguments[3]
    return (source in {os.fsencode(path) for path in aliases}
            and arguments[2] == b"rw,allow_other,fsname=" + source
            and arguments[4] == os.fsencode(mountpoint))


def linux_ufs2_driver(mounted, mapper, alias, driver_sha256):
    import os
    from pathlib import Path
    import stat

    driver_path = str(root_path(Path("/usr/local/bin/fuse-ufs").resolve(strict=True)))
    fuse = os.stat("/dev/fuse", follow_symlinks=False)
    if not stat.S_ISCHR(fuse.st_mode) or fuse.st_rdev != os.makedev(10, 229):
        raise ValueError("UFS2 observation requires the native FUSE character device")

    candidate = None
    for count, entry in enumerate(Path("/proc").iterdir(), 1):
        if count > 100000:
            raise ValueError("UFS2 driver observation exceeds the process count limit")
        if not (entry.name.isascii() and entry.name.isdecimal()):
            continue
        try:
            if os.readlink(entry / "exe") != driver_path:
                continue
            with (entry / "cmdline").open("rb") as stream:
                arguments = stream.read(16385)
            if not linux_ufs2_driver_arguments(arguments, driver_path, (alias, mapper["path"]), mounted["mountpoint"]):
                continue
            process = linux_process_identity(int(entry.name))
            if (process["uids"] != [0] * 4 or process["namespaces"]["mnt"] != mounted["namespace"]
                    or process["state"] in {"Z", "X", "x"}):
                continue
            descriptors = linux_process_descriptors(process["pid"])
            mapper_held = any(item["kind"] == "block" and item["rdevice"] == mapper["block_device"]
                              and item["flags"] & os.O_ACCMODE == os.O_RDWR
                              and not item["flags"] & os.O_PATH for item in descriptors)
            fuse_held = any(stat.S_ISCHR(item["mode"]) and item["rdevice"] == fuse.st_rdev
                            and item["flags"] & os.O_ACCMODE == os.O_RDWR
                            and not item["flags"] & os.O_PATH for item in descriptors)
            if not (mapper_held and fuse_held):
                continue
            executable = trusted_process_executable(process["pid"], driver_path, driver_sha256)
            if linux_process_stat(process["pid"])["start_ticks"] != process["start_ticks"]:
                raise ValueError("UFS2 driver birth changed during observation")
            if candidate is not None:
                raise ValueError("more than one corrected UFS2 driver holds the case mapper and mountpoint")
            candidate = {"process": process, "executable": executable}
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    if candidate is None:
        raise ValueError("no corrected UFS2 driver holds the case mapper and mountpoint")
    return candidate


def observe_linux_ufs2(mounted, mapper, driver_sha256):
    """Bind one writable FUSE mount to its UFS2 mapper and verified driver."""
    import os
    from pathlib import Path
    import re
    import stat
    import subprocess

    if os.geteuid() != 0 or not isinstance(driver_sha256, str) or re.fullmatch(r"[a-f0-9]{64}", driver_sha256) is None:
        raise ValueError("UFS2 observation requires administrator access and the setup driver digest")
    alias = linux_ufs2_mapper_path(mounted, mapper)
    node = os.stat(mapper["path"], follow_symlinks=False)
    if (not stat.S_ISBLK(node.st_mode) or node.st_rdev != mapper["block_device"]
            or Path(alias).resolve(strict=True) != Path(mapper["path"])):
        raise ValueError("UFS2 mapper alias changed after admission")
    blkid = next((root_path(path.resolve(strict=True)) for path in
                  (Path("/usr/sbin/blkid"), Path("/usr/bin/blkid")) if path.is_file()), None)
    if blkid is None:
        raise ValueError("UFS2 observation requires the system blkid executable")
    result = subprocess.run([str(blkid), "-p", "-s", "TYPE", "-s", "VERSION", "-o", "export",
                             "--", mapper["path"]], capture_output=True, timeout=15, check=True)
    fields = result.stdout.splitlines()
    if sorted(fields) != [b"DEVNAME=" + os.fsencode(mapper["path"]), b"TYPE=ufs", b"VERSION=2"]:
        raise ValueError("decrypted mapper does not contain a UFS2 filesystem")
    driver = linux_ufs2_driver(mounted, mapper, alias, driver_sha256)
    current = os.stat(mapper["path"], follow_symlinks=False)
    if ((current.st_dev, current.st_ino, current.st_mode, current.st_rdev)
            != (node.st_dev, node.st_ino, node.st_mode, node.st_rdev)
            or Path(alias).resolve(strict=True) != Path(mapper["path"])):
        raise ValueError("UFS2 case mapper changed during driver observation")
    return {"filesystem": "ufs2", "mount_id": mounted["mount_id"], "mapper": mapper["path"], "driver": driver}


# The storage fixture compiles these read-only functions into its isolated
# administrator program with its existing root_path and storage_source_record.
UFS2_OBSERVERS = (
    linux_proc_bytes, decode_linux_process_stat, decode_linux_process_status,
    linux_process_boot, linux_process_stat, linux_process_identity,
    linux_fdinfo, linux_process_descriptors, trusted_process_executable,
    linux_ufs2_mapper_path, linux_ufs2_driver_arguments, linux_ufs2_driver, observe_linux_ufs2,
)
