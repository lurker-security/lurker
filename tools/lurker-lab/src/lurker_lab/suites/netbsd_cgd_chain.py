"""Read the native backing identity for an installed CGD file fixture."""

import fcntl
import os
from pathlib import Path
import platform
import re
import stat
import struct


def cgd_backing_unit(output, unit):
    if not isinstance(unit, str) or not re.fullmatch(r"cgd(?:0|[1-9][0-9]{0,4})", unit):
        raise ValueError("CGD query requires one native unit")
    match = re.fullmatch(re.escape(unit) + r": (vnd(?:0|[1-9][0-9]{0,4}))d aes-xts *\n", output)
    if match is None:
        raise ValueError("CGD query does not bind this AES-XTS mapping to a vnode disk")
    return match[1]


def vnode_backing_identity(unit):
    """Read VNDIOCGET from the protected raw vnode node without attaching it."""
    if (platform.system() != "NetBSD" or platform.machine() not in {"amd64", "x86_64"}
            or os.geteuid() != 0 or not isinstance(unit, str)
            or not re.fullmatch(r"vnd(?:0|[1-9][0-9]{0,4})", unit)):
        raise ValueError("vnode identity requires one native NetBSD amd64 vnode unit and root")
    # NetBSD <dev/vndvar.h> and <sys/ioccom.h>. The amd64 layout has a
    # four-byte unit followed by aligned 64-bit dev_t and ino_t fields.
    layout = struct.Struct("@i4xQQ")
    query = 0xC0000000 | (layout.size << 16) | (ord("F") << 8) | 3
    number = int(unit[3:])
    data = bytearray(layout.pack(number, 0, 0))
    path = Path("/dev") / ("r" + unit + "d")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
            raise ValueError("vnode observation did not open a native root-owned raw node")
        fcntl.ioctl(descriptor, query, data)
        selected, device, inode = layout.unpack(data)
        if selected != number or inode <= 0:
            raise ValueError("vnode unit has no backing inode or changed during observation")
        current = path.lstat()
        if ((current.st_dev, current.st_ino, current.st_mode, current.st_uid, current.st_rdev)
                != (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_rdev)):
            raise ValueError("vnode device node changed during observation")
    finally:
        os.close(descriptor)
    return {"unit": unit, "source_device": device, "source_inode": inode, "authority": "VNDIOCGET"}


def cgd_source_chain(output, unit, source):
    vnode = vnode_backing_identity(cgd_backing_unit(output, unit))
    if (vnode["source_device"], vnode["source_inode"]) != (source["device"], source["inode"]):
        raise ValueError("CGD vnode is bound to a different source image")
    return {"unit": unit, "path": "/dev/" + unit + "d", "cipher": "aes-xts", "backing": vnode}
