"""Read the native backing identity for an installed CGD file fixture."""

import fcntl
import os
from pathlib import Path
import platform
import re
import stat
import struct

from .bsd_mounts import parse_native_mounts
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .netbsd_ffs_identity import ffs_mount_record, ffs_superblock_identity
from .netbsd_guard import root_path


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


def ntfs_mount_record(rows, descriptor):
    expected_type = "puffs|perfuse|fuseblk"
    matches = [row for row in rows if row["target"] == descriptor["mountpoint"]]
    if (descriptor["system"] != "NetBSD" or descriptor["filesystem"] != expected_type
            or descriptor["fsid_authority"] != "descriptor" or descriptor["readonly"] is not False
            or len(matches) != 1):
        raise ValueError("The held NetBSD directory does not identify a writable NTFS mount")
    mounted = matches[0]
    if (mounted["type"] != expected_type or mounted["source"] != descriptor["source"]
            or "read-only" in mounted["flags"] or sum(row["source"] == mounted["source"] for row in rows) != 1):
        raise ValueError("Native mount does not identify one writable NTFS partition")
    return mounted


def cgd_ntfs_identity(raw, raw_info, image_bytes):
    if type(image_bytes) is not int or image_bytes != 512 * 1024**2:
        raise ValueError('NetBSD CGD/NTFS requires the fixed private image extent')
    descriptor = os.open(raw, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(descriptor)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_rdev')
        expected = tuple(getattr(raw_info, name) for name in fields)
        if tuple(getattr(held, name) for name in fields) != expected:
            raise ValueError('NetBSD CGD raw NTFS device changed before the boot sector read')
        # The CGD disklabel reserves the first 2048 sectors outside the NTFS slice.
        facts = decode_ntfs_boot_sector(os.pread(descriptor, 512, 0), image_bytes - 2048 * 512)
        if tuple(getattr(Path(raw).lstat(), name) for name in fields) != expected:
            raise ValueError('NetBSD CGD raw NTFS device changed during the boot sector read')
        return facts | {'raw_partition': raw, 'type': 'ntfs'}
    finally:
        os.close(descriptor)


def observe_mounted_cgd(claim, descriptor, query, *, filesystem="ffs"):
    """Bind the caller descriptor and native mount to the original CGD vnode file."""
    if filesystem not in {"ffs", "ufs1", "ntfs"}:
        raise ValueError("NetBSD fixture requires its planned inner filesystem")
    if descriptor["mountpoint"] != claim["mountpoint"]:
        raise ValueError("NetBSD caller descriptor changed the original fixture path")
    is_ffs = filesystem in {"ffs", "ufs1"}
    partition = "d" if is_ffs else "a"
    match = re.fullmatch(r"/dev/(cgd(?:0|[1-9][0-9]{0,4}))" + partition, descriptor["source"])
    if match is None:
        raise ValueError("NetBSD caller descriptor does not name a native CGD file mapping")
    unit = match[1]
    raw = "/dev/r" + unit + partition
    mount = root_path("/sbin/mount")
    cgdconfig = root_path("/sbin/cgdconfig")

    def observe(argv):
        result = query(argv)
        if result["exit"] != 0 or result["stderr"]:
            raise ValueError("Native NetBSD source observation did not complete successfully")
        return result["stdout"]

    def mount_row():
        rows = parse_native_mounts(observe([str(mount)]), "NetBSD")
        return ffs_mount_record(rows, descriptor) if is_ffs else ntfs_mount_record(rows, descriptor)

    def cgd_chain():
        return cgd_source_chain(observe([str(cgdconfig), "-lv", unit]), unit, claim["source"])

    original_mount, original_cgd = mount_row(), cgd_chain()
    block = Path(descriptor["source"]).lstat()
    raw_info = Path(raw).lstat()
    if (not stat.S_ISBLK(block.st_mode) or not stat.S_ISCHR(raw_info.st_mode)
            or block.st_uid != 0 or raw_info.st_uid != 0
            or (is_ffs and block.st_rdev != descriptor["root"]["device"])
            or os.minor(block.st_rdev) != os.minor(raw_info.st_rdev)):
        raise ValueError("Native NetBSD CGD device nodes differ from the caller descriptor")
    if is_ffs:
        dumpfs = root_path("/usr/sbin/dumpfs")
        version = "ufs1" if filesystem == "ufs1" else "ufs2"
        identity = {"ffs": ffs_superblock_identity(observe([str(dumpfs), "-s", raw]), raw, filesystem=version),
                    "wapbl": True}
    else:
        fstyp = root_path("/usr/sbin/fstyp")
        if observe([str(fstyp), "-u", raw]) != "ntfs\n":
            raise ValueError("Native CGD data partition is not NTFS")
        identity = {"ntfs": cgd_ntfs_identity(raw, raw_info, claim['source']['bytes'])}
    if mount_row() != original_mount or cgd_chain() != original_cgd:
        raise ValueError("NetBSD CGD mount or its vnode backing changed during observation")
    return {"system": "NetBSD", "boot": claim["lock"]["boot"], "image": claim["image"],
            "source": claim["source"], "profile": claim["profile"], "cgd": original_cgd,
            "mount": descriptor, **identity}
