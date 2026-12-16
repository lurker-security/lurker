"""Independently identify the fixed UFS1 filesystem on the admitted mapper."""

from .linux_state import mount_inventory
from lurker_lab.suites.storage.mounted_identity import mount_unescape


def decode_ufs1_superblock(data):
    import struct

    # FreeBSD sys/ufs/ffs/fs.h defines SBLOCK_UFS1 at 8192 bytes.
    # The magic is the last 32-bit value of the 1376-byte struct fs.
    if type(data) is not bytes or len(data) != 1376:
        raise ValueError("native UFS1 superblock is truncated")
    magic = data[1372:1376]
    order = {b"\x54\x19\x01\x00": "<", b"\x00\x01\x19\x54": ">"}.get(magic)
    if order is None:
        raise ValueError("native filesystem does not have the UFS1 magic")
    block, fragment, fragments_per_block = struct.unpack_from(order + "III", data, 48)
    if (fragment not in {512, 1024, 2048, 4096, 8192}
            or block not in {4096, 8192, 16384, 32768, 65536}
            or fragments_per_block not in {1, 2, 4, 8}
            or fragment * fragments_per_block != block):
        raise ValueError("native UFS1 block and fragment geometry is invalid")
    identifier = struct.unpack_from(order + "II", data, 144)
    return {"filesystem": "ufs1", "filesystem_id": [f"{part:08x}" for part in identifier],
            "block_bytes": block, "fragment_bytes": fragment, "superblock_offset": 8192}


def check_ufs1_mount(mount, row, mapper):
    flavor = [option for option in row["super_options"] if option.startswith("ufstype=")]
    if (mount["filesystem"] != "ufs" or row["filesystem"] != "ufs" or flavor != ["ufstype=44bsd"]
            or mount["mount_root"] != "/" or row["root"] != "/" or mount["readonly"] is not False
            or row["id"] != int(mount["mount_id"])
            or any(set(row[key]) & {"ro", "rw"} != {"rw"} for key in ("options", "super_options"))
            or row["device"] != mapper["device"] or mount["filesystem_device"] != mapper["device"]
            or mapper["readonly"] is not False):
        raise ValueError("writable native 44bsd mount does not match the admitted mapper")


def linux_ufs1_identity(mount, mapper):
    import os
    from pathlib import Path
    import re
    import stat

    if os.geteuid() != 0 or re.fullmatch(r"/dev/dm-(?:0|[1-9][0-9]{0,6})", mapper["path"]) is None:
        raise ValueError("native UFS1 observation requires its administrator mapper")
    rows = mount_inventory(Path("/proc/self/mountinfo").read_text())
    selected = [row for row in rows if mount_unescape(row["mountpoint"]) == mount["mountpoint"]]
    if len(selected) != 1:
        raise ValueError("UFS1 fixture must have one exact native mount")
    check_ufs1_mount(mount, selected[0], mapper)
    path = Path(mapper["path"])
    sysfs = Path("/sys/class/block", path.name)
    if sysfs.resolve(strict=True) != Path("/sys/devices/virtual/block", path.name):
        raise ValueError("UFS1 mapper sysfs topology is not canonical")
    if (sysfs / "queue/logical_block_size").read_text().strip() != "512":
        raise ValueError("UFS1 mapper does not have 512-byte logical sectors")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISBLK(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o002
                or before.st_rdev != mapper["block_device"]):
            raise ValueError("UFS1 mapper block identity changed")
        filesystem = decode_ufs1_superblock(os.pread(descriptor, 1376, 8192))
        after = os.lstat(path)
        if (before.st_dev, before.st_ino, before.st_mode, before.st_rdev) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_rdev):
            raise ValueError("UFS1 mapper was replaced during observation")
    finally:
        os.close(descriptor)
    return filesystem | {"device_path": str(path), "sector_bytes": 512}
