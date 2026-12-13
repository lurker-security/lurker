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


def linux_ufs2_driver_arguments(raw, driver_path, aliases, mountpoint, option_suffix=''):
    import os

    if type(raw) is not bytes or len(raw) > 16384 or not raw.endswith(b"\x00"):
        return False
    arguments = raw[:-1].split(b"\x00")
    if len(arguments) != 5 or arguments[0] != os.fsencode(driver_path) or arguments[1] != b"-o":
        return False
    source = arguments[3]
    return (source in {os.fsencode(path) for path in aliases}
            and arguments[2] == b"rw,allow_other,fsname=" + source + os.fsencode(option_suffix)
            and arguments[4] == os.fsencode(mountpoint))


def linux_ufs2_attached_driver(mounted, aliases, backing, driver_sha256, option_suffix=''):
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
            if not linux_ufs2_driver_arguments(arguments, driver_path, aliases, mounted["mountpoint"], option_suffix):
                continue
            process = linux_process_identity(int(entry.name))
            if (process["uids"] != [0] * 4 or process["namespaces"]["mnt"] != mounted["namespace"]
                    or process["state"] in {"Z", "X", "x"}):
                continue
            descriptors = linux_process_descriptors(process["pid"])
            backing_held = any(all(item.get(name) == value for name, value in backing.items())
                               and item["flags"] & os.O_ACCMODE == os.O_RDWR
                               and not item["flags"] & os.O_PATH for item in descriptors)
            fuse_held = any(stat.S_ISCHR(item["mode"]) and item["rdevice"] == fuse.st_rdev
                            and item["flags"] & os.O_ACCMODE == os.O_RDWR
                            and not item["flags"] & os.O_PATH for item in descriptors)
            if not (backing_held and fuse_held):
                continue
            executable = trusted_process_executable(process["pid"], driver_path, driver_sha256)
            if linux_process_stat(process["pid"])["start_ticks"] != process["start_ticks"]:
                raise ValueError("UFS2 driver birth changed during observation")
            if candidate is not None:
                raise ValueError("more than one corrected UFS2 driver holds the case backing and mountpoint")
            candidate = {"process": process, "executable": executable}
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    if candidate is None:
        raise ValueError("no corrected UFS2 driver holds the case backing and mountpoint")
    return candidate


def linux_ufs2_driver(mounted, mapper, alias, driver_sha256):
    backing = {"kind": "block", "rdevice": mapper["block_device"]}
    return linux_ufs2_attached_driver(mounted, (alias, mapper["path"]), backing, driver_sha256)


def decode_ufs2_superblock(raw):
    import struct

    # FreeBSD struct fs as serialized by the pinned rufs driver. Mutable
    # counters are omitted so writing files does not change this identity.
    if len(raw) != 2048:
        raise ValueError("UFS2 superblock read is incomplete")
    endian = {b"\x19\x01\x54\x19": "<", b"\x19\x54\x01\x19": ">"}.get(raw[1372:1376])
    if endian is None:
        raise ValueError("decrypted mapper does not contain a UFS2 filesystem")
    groups, block, fragment, ratio = struct.unpack_from(endian + "4I", raw, 44)
    first, second = struct.unpack_from(endian + "2I", raw, 144)
    if groups == 0 or (block, fragment, ratio) != (32768, 4096, 8) or not (first or second):
        raise ValueError("UFS2 superblock does not have the expected geometry and filesystem ID")
    return {"filesystem_id": f"{first:08x}{second:08x}", "groups": groups,
            "block_bytes": block, "fragment_bytes": fragment, "superblock_offset": 65536}


def observe_linux_ufs2(mounted, mapper, driver_sha256):
    """Bind one writable FUSE mount to its UFS2 mapper and verified driver."""
    import os
    from pathlib import Path
    import re
    import stat

    if os.geteuid() != 0 or not isinstance(driver_sha256, str) or re.fullmatch(r"[a-f0-9]{64}", driver_sha256) is None:
        raise ValueError("UFS2 observation requires administrator access and the preflight driver digest")
    alias = linux_ufs2_mapper_path(mounted, mapper)
    path = Path(mapper["path"])
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        node = os.fstat(descriptor)
        if (not stat.S_ISBLK(node.st_mode) or node.st_rdev != mapper["block_device"]
                or Path(alias).resolve(strict=True) != path):
            raise ValueError("UFS2 mapper alias changed after admission")
        geometry = decode_ufs2_superblock(os.pread(descriptor, 2048, 65536))
        driver = linux_ufs2_driver(mounted, mapper, alias, driver_sha256)
        current = path.lstat()
        if ((current.st_dev, current.st_ino, current.st_mode, current.st_rdev)
                != (node.st_dev, node.st_ino, node.st_mode, node.st_rdev)
                or Path(alias).resolve(strict=True) != path
                or decode_ufs2_superblock(os.pread(descriptor, 2048, 65536)) != geometry):
            raise ValueError("UFS2 case mapper changed during driver observation")
    finally:
        os.close(descriptor)
    return geometry | {"filesystem": "ufs2", "mount_id": mounted["mount_id"], "mapper": str(path), "driver": driver}


# The storage fixture compiles these read-only functions into its isolated
# administrator program with its existing root_path and storage_source_record.
UFS2_OBSERVERS = (
    linux_proc_bytes, decode_linux_process_stat, decode_linux_process_status,
    linux_process_boot, linux_process_stat, linux_process_identity,
    linux_fdinfo, linux_process_descriptors, trusted_process_executable,
    linux_ufs2_mapper_path, linux_ufs2_driver_arguments, linux_ufs2_attached_driver, linux_ufs2_driver,
    decode_ufs2_superblock, observe_linux_ufs2,
)
