"""Read OpenBSD amd64 vnode and FFS identities without changing storage."""

from contextlib import contextmanager
import fcntl
import os
import platform
import re
import stat
import struct

from lurker_lab.common.openbsd_guard import root_path


# OpenBSD amd64 <dev/vndioctl.h>, <sys/ioccom.h> and <ufs/ffs/fs.h>.
VND_QUERY = struct.Struct("@1024siIQ")
VNDIOCGET = 0xC0000000 | (VND_QUERY.size << 16) | (ord("F") << 8) | 3
FFS1_OFFSET = 8192
FFS2_OFFSET = 65536
SUPERBLOCK_SIZE = 8192


def node_identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_rdev


@contextmanager
def raw_node(name):
    if (platform.system() != "OpenBSD" or platform.machine() != "amd64" or os.geteuid() != 0
            or not re.fullmatch(r"r(?:vnd(?:0|[1-9][0-9]{0,4})[ac]|sd(?:0|[1-9][0-9]{0,4})a)", name)):
        raise ValueError("Storage observation requires an OpenBSD amd64 administrator and an exact raw device")
    path = root_path("/dev", True) / name
    before = path.lstat()
    if not stat.S_ISCHR(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022:
        raise ValueError("Storage observation requires a protected raw device node")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if node_identity(os.fstat(descriptor)) != node_identity(before):
            raise ValueError("Raw device identity changed before observation")
        yield descriptor, before
        if node_identity(path.lstat()) != node_identity(before):
            raise ValueError("Raw device identity changed during observation")
    finally:
        os.close(descriptor)


def vnode_backing_identity(unit):
    if not isinstance(unit, str) or not re.fullmatch(r"vnd(?:0|[1-9][0-9]{0,4})", unit):
        raise ValueError("VNDIOCGET requires an exact OpenBSD vnode unit")
    if VND_QUERY.size != 1040:
        raise ValueError("OpenBSD vnode query has an unexpected native ABI")
    # Kernel unit -1 restricts this query to the unit of this descriptor.
    query = bytearray(VND_QUERY.pack(b"", -1, 0, 0))
    with raw_node("r" + unit + "c") as (descriptor, _):
        fcntl.ioctl(descriptor, VNDIOCGET, query)
    _, selected, device, inode = VND_QUERY.unpack(query)
    if selected != int(unit[3:]) or inode <= 0:
        raise ValueError("Kernel vnode query returned a different unit or no attached backing file")
    return {"unit": unit, "source_device": device, "source_inode": inode, "authority": "VNDIOCGET"}


def ffs1_identity(superblock):
    if len(superblock) != SUPERBLOCK_SIZE:
        raise ValueError("Native FFSv1 superblock read has an unexpected length")
    magic, = struct.unpack_from("<I", superblock, 1372)
    fragments, = struct.unpack_from("<i", superblock, 36)
    block, fragment, ratio = struct.unpack_from("<iii", superblock, 48)
    first_id, second_id = struct.unpack_from("<II", superblock, 144)
    if (magic != 0x011954 or not (first_id or second_id) or fragments <= 0
            or not 512 <= fragment <= block <= 65536 or fragment & (fragment - 1) or block & (block - 1)
            or ratio not in (1, 2, 4, 8) or block != fragment * ratio):
        raise ValueError("Native raw partition does not identify a standard FFSv1 superblock")
    return {"filesystem": "ufs1", "id": f"{first_id:08x}:{second_id:08x}", "superblock_offset": FFS1_OFFSET,
            "block_bytes": block, "fragment_bytes": fragment, "filesystem_bytes": fragment * fragments}


def ffs2_identity(superblock):
    if len(superblock) != SUPERBLOCK_SIZE:
        raise ValueError("Native FFSv2 superblock read has an unexpected length")
    magic, = struct.unpack_from("<I", superblock, 1372)
    location, = struct.unpack_from("<q", superblock, 1000)
    first_id, second_id = struct.unpack_from("<II", superblock, 144)
    block, fragment = struct.unpack_from("<ii", superblock, 48)
    fragments, = struct.unpack_from("<q", superblock, 1080)
    if (magic != 0x19540119 or location != FFS2_OFFSET or not (first_id or second_id) or fragments <= 0
            or not 512 <= fragment <= block <= 65536 or fragment & (fragment - 1) or block & (block - 1)):
        raise ValueError("Native raw partition does not identify a standard FFSv2 superblock")
    return {"filesystem": "ufs2", "id": f"{first_id:08x}:{second_id:08x}", "superblock_offset": location,
            "block_bytes": block, "fragment_bytes": fragment, "filesystem_bytes": fragment * fragments}


def raw_ffs1_identity(disk, block_device, *, provider="sd"):
    if (provider not in {"sd", "vnd"} or not isinstance(disk, str)
            or not re.fullmatch(rf"{provider}(?:0|[1-9][0-9]{{0,4}})", disk)):
        raise ValueError("FFSv1 observation requires its assigned OpenBSD disk unit")
    with raw_node("r" + disk + "a") as (descriptor, info):
        if os.minor(info.st_rdev) != os.minor(block_device):
            raise ValueError("OpenBSD raw and block device nodes select different partitions")
        return ffs1_identity(os.pread(descriptor, SUPERBLOCK_SIZE, FFS1_OFFSET))


def raw_ffs2_identity(disk, block_device, *, provider="sd"):
    if (provider not in {"sd", "vnd"} or not isinstance(disk, str)
            or not re.fullmatch(rf"{provider}(?:0|[1-9][0-9]{{0,4}})", disk)):
        raise ValueError("FFSv2 observation requires its assigned OpenBSD disk unit")
    with raw_node("r" + disk + "a") as (descriptor, info):
        if os.minor(info.st_rdev) != os.minor(block_device):
            raise ValueError("OpenBSD raw and block device nodes select different partitions")
        return ffs2_identity(os.pread(descriptor, SUPERBLOCK_SIZE, FFS2_OFFSET))
