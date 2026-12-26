"""Read the FAT32 geometry of an owned DragonFly VeraCrypt mount."""

import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess


def fat32_geometry(sector, mapper_sectors, *, include_serial=False):
    if len(sector) != 512 or sector[-2:] != b"\x55\xaa":
        raise AssertionError("FAT32 mapper lacks its complete boot sector")
    sector_size, cluster_sectors, reserved, tables, fixed_root_entries, short_total = struct.unpack_from(
        "<HBHBHH", sector, 11)
    short_fat = struct.unpack_from("<H", sector, 22)[0]
    total, table_sectors = struct.unpack_from("<II", sector, 32)
    version = struct.unpack_from("<H", sector, 42)[0]
    root_cluster = struct.unpack_from("<I", sector, 44)[0]
    data_sector = reserved + tables * table_sectors
    if (sector_size != 512 or cluster_sectors not in {8, 16, 32, 64, 128} or not reserved
            or tables not in {1, 2} or not table_sectors or fixed_root_entries or short_total or short_fat or version
            or not data_sector < total <= mapper_sectors or data_sector % 8):
        raise AssertionError("FAT32 capacity, cluster size or data alignment differs")
    clusters = (total - data_sector) // cluster_sectors
    table_entries = table_sectors * sector_size // 4
    if not 65525 <= clusters <= 0x0FFFFFF5 or table_entries < clusters + 2 or not 2 <= root_cluster <= clusters + 1:
        raise AssertionError("FAT32 table cannot address its full data region")
    result = {"total_bytes": total * sector_size, "data_offset_bytes": data_sector * sector_size,
              "cluster_bytes": cluster_sectors * sector_size, "clusters": clusters, "table_entries": table_entries}
    if include_serial:
        serial = struct.unpack_from("<I", sector, 67)[0]
        if sector[66] not in {0x28, 0x29} or serial == 0:
            raise AssertionError("FAT32 boot sector lacks its extended volume serial")
        result["volume_serial"] = f"{serial:08x}"
    return result


def owned_dragonfly_veracrypt_mapper(source, target, filesystem):
    if platform.system() != "DragonFly" or os.geteuid() != 0 or not os.path.ismount(target):
        raise AssertionError("VeraCrypt observation requires the live native test mount")
    native_type, label = {"fat32": ("msdos", ""), "hammer2": ("hammer2", "@DATA")}[filesystem]
    registry = Path("/var/run/lurker-run/0/bsd")
    folder = registry.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != 0 or stat.S_IMODE(folder.st_mode) != 0o700:
        raise AssertionError("Native BSD session directory is not administrator-owned")
    image = source.lstat()
    if not stat.S_ISREG(image.st_mode) or image.st_nlink != 1 or image.st_size < 260 * 1024**2:
        raise AssertionError("VeraCrypt observation requires the fresh image of at least 260 MiB")
    identity = {"dev": image.st_dev, "ino": image.st_ino}
    matches = []
    for path in registry.glob("*.json"):
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                    or info.st_nlink != 1 or not 0 < info.st_size <= 65536):
                raise AssertionError("Native session record is outside the private registry")
            record = json.loads(stream.read(65537))
        if record.get("source") == str(source):
            matches.append((path, record))
    if len(matches) != 1:
        raise AssertionError("VeraCrypt observation requires one original image session")
    path, record = matches[0]
    identifier = record.get("id", "")
    mounted, mapping = record.get("mounted") or {}, record.get("dragonfly_veracrypt") or {}
    name = "lurker_vc_" + identifier.replace("-", "_")
    mapped = "/dev/mapper/" + name
    mount_source = mapped + label
    sectors = mapping.get("sectors")
    if (not re.fullmatch(r"[0-9]{1,24}-[0-9]{1,24}-[0-9]{1,24}", identifier) or path.stem != identifier
            or record.get("version") != 1 or record.get("backend") != "veracrypt" or record.get("identity") != identity
            or record.get("physical") is not None or record.get("readonly") is not False or record.get("mapped") != mapped
            or mounted.get("target") != str(target) or mounted.get("source") != mount_source or mounted.get("filesystem") != native_type
            or mounted.get("readonly") is not False or mapping.get("filesystem") != filesystem or mapping.get("removing") is not False
            or type(sectors) is not int or not 0 < sectors < image.st_size // 512):
        raise AssertionError("VeraCrypt session differs from its owned file and writable mount")
    output = subprocess.check_output(["/sbin/mount"], timeout=15, text=True).splitlines()
    expected = f"{mount_source} on {target} ({native_type}"
    matching = [line for line in output if line.startswith((expected + ",", expected + ")"))]
    if len(matching) != 1 or "read-only" in matching[0][len(expected):]:
        raise AssertionError("The live writable native mount no longer matches the VeraCrypt session")
    status = subprocess.check_output(["/sbin/dmsetup", "status", name], timeout=15, text=True).splitlines()
    if len(status) != 1 or status[0].split()[:3] != ["0", str(sectors), "crypt"]:
        raise AssertionError("Native encrypted mapper extent differs from the VeraCrypt session")
    return mapped, sectors


def owned_dragonfly_fat32_mapper(source, target, *, include_serial=False):
    mapped, sectors = owned_dragonfly_veracrypt_mapper(source, target, "fat32")
    descriptor = os.open(mapped, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        node = os.fstat(descriptor)
        if (not (stat.S_ISCHR(node.st_mode) or stat.S_ISBLK(node.st_mode)) or node.st_uid != 0
                or node.st_mode & 0o022 or not node.st_rdev):
            raise AssertionError("FAT32 exchange mapper is not an administrator-owned device")
        result = fat32_geometry(os.pread(descriptor, 512, 0), sectors, include_serial=include_serial)
        current = Path(mapped).lstat()
        if (current.st_dev, current.st_ino, current.st_rdev) != (node.st_dev, node.st_ino, node.st_rdev):
            raise AssertionError("The native FAT32 device changed during observation")
    finally:
        os.close(descriptor)
    return result
