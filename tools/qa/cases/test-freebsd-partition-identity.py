#!/usr/bin/env python3
"""Read the identity of one assigned or private FreeBSD data partition."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
from uuid import UUID as Guid
import xml.etree.ElementTree as ET


UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
DATA_TYPES = {"freebsd", "freebsd-ufs", "freebsd-zfs", "linux-data", "ms-basic-data"}
MIN_BYTES = dict.fromkeys(("xfs", "ufs1", "ufs2", "ext4", "hammer2", "exfat", "ntfs", "zfs"), 512 * 1024**2)
MIN_BYTES["btrfs"] = 4 * 1024**3
CTL = "/usr/sbin/ctladm"
MIB = 1024**2


def match_one(items, problem):
    matches = list(items)
    if len(matches) != 1:
        raise ValueError(problem)
    return matches[0]


def disk_transport(disk, cam):
    if re.fullmatch(r"vtbd[0-9]+", disk):
        return "virtio"
    if re.fullmatch(r"(?:nda|nvd)[0-9]+", disk):
        return "nvme"
    driver = None
    matches = []
    for line in cam.splitlines():
        bus = re.fullmatch(r"scbus-?[0-9]+ on ([A-Za-z0-9_-]+) bus [0-9]+:", line.strip())
        if bus:
            driver = re.sub(r"[0-9]+$", "", bus[1])
        elif driver:
            devices = re.search(r"\(([A-Za-z0-9_,]*)\)\s*$", line)
            if devices and disk in devices[1].split(","):
                matches.append(driver)
    mapping = {"umass-sim": "usb", "vtscsi": "virtio-scsi", "ahcich": "sata", "ata": "ata", "camsim": "camsim"}
    return mapping.get(matches[0]) if len(matches) == 1 else None


def local_port(ports, *, online):
    """Reject shared targets, mapped LUNs and all network or hardware frontends."""
    if (ports.tag != "ctlportlist" or len(ports) != 3
            or any(port.tag != "targ_port" or port.find("lun_map") is not None for port in ports)
            or len({port.get("id") for port in ports}) != 3
            or {port.findtext("frontend_type") for port in ports} != {"camsim", "ioctl", "tpc"}):
        raise ValueError("The local CTL target has other ports or mappings")
    port = ports.find("targ_port[frontend_type='camsim']")
    if (not re.fullmatch(r"0|[1-9][0-9]{0,3}", port.get("id", ""))
            or port.findtext("port_name") != "camsim" or port.findtext("port_type") != "8"
            or port.findtext("online") != ("YES" if online else "NO")):
        raise ValueError("The local CAM SIM port changed")
    return port.get("id")


def check_lun(luns, assignment):
    backing = assignment["backing"]
    expected = {"backend_type": "block", "lun_type": "0", "size": str(assignment["bytes"] // 512),
                "blocksize": "512", "serial_number": assignment["serial"], "device_id": backing["lunid"],
                "file": backing["path"]}
    if (luns.tag != "ctllunlist" or len(luns) != 1 or luns[0].tag != "lun" or luns[0].attrib != {"id": "0"}
            or len({field.tag for field in luns[0]}) != len(luns[0])
            or any(luns[0].findtext(key) != value for key, value in expected.items())):
        raise ValueError("The CTL target does not have the sole original file-backed LUN")


def backing_identity(path, size):
    if (not re.fullmatch(r"/srv/build/lurker/protected/lab/freebsd-guardian-fixtures/disk-[0-9a-f]{32}/disk\.img", str(path))
            or path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode)):
        raise ValueError("The private disk image path changed")
    for parent in path.parents:
        info = parent.lstat()
        if info.st_uid or info.st_mode & 0o022:
            raise ValueError("The private disk image has an unsafe parent")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid or info.st_nlink != 1 or info.st_size != size
                or stat.S_IMODE(path.parent.stat().st_mode) != 0o700):
            raise ValueError("The private disk image changed ownership, mode or length")
        header = stream.read(1152)
        # mkimg writes the first GPT entry at LBA 2. Match it to the live GEOM record.
        if (len(header) != 1152 or header[512:520] != b"EFI PART"
                or struct.unpack_from("<Q", header, 584)[0] != 2 or not any(header[1040:1056])
                or struct.unpack_from("<QQ", header, 1056) != (MIB // 512, (size - MIB) // 512 - 1)):
            raise ValueError("The private image lacks its original GPT extent")
        return info.st_dev, info.st_ino, str(Guid(bytes_le=header[1040:1056]))


def verify_backing(assignment, *, online):
    backing = assignment["backing"]
    image = Path(backing["path"])
    if (native_output("/sbin/sysctl", "-n", "kern.cam.ctl.ha_id", "kern.cam.ctl.ha_link").split() != [b"0", b"0"]
            or local_port(ET.fromstring(native_output(CTL, "portlist", "-x")), online=online) != backing["port"]
            or backing_identity(image, assignment["bytes"]) != (
                backing["device"], backing["inode"], assignment["partition_uuid"])):
        raise ValueError("The local port or backing image identity changed")
    # The installed command can run after preparation in a different process.
    # Match the protected journal to the live machine lock on every observation.
    active = Path("/srv/build/lurker/protected/lab/active")
    claim = json.loads(private_record(image.with_name("claim.json")))
    owner = json.loads(private_record(active / "owner.json"))
    if (claim["assignment"] != assignment or claim["request"]["owner"] != owner
            or image.parent.name != "disk-" + claim["request"]["transaction"]
            or private_record(active / "token").strip() != owner["token"].encode("ascii")):
        raise ValueError("The local CAM disk no longer has its original machine lock")
    check_lun(ET.fromstring(native_output(CTL, "devlist", "-x")), assignment)


def private_record(path):
    if path.resolve(strict=True) != path or path.parent.stat().st_uid or stat.S_IMODE(path.parent.stat().st_mode) != 0o700:
        raise ValueError("The private disk journal directory changed")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_uid or info.st_nlink != 1
                or not 0 < info.st_size <= 16384):
            raise ValueError("The private disk journal is unsafe")
        return stream.read(16385)


def partition_record(assignment, filesystem, raw_geom, cam, mounts, swaps):
    fields = {"kind", "serial", "bytes", "transport", "partition_uuid"}
    virtual = isinstance(assignment, dict) and assignment.get("kind") == "virtual-disk"
    if virtual:
        fields.add("backing")
        backing = assignment.get("backing")
        if (not isinstance(backing, dict) or set(backing) != {"path", "device", "inode", "lunid", "port"}
                or not re.fullmatch(r"LL[0-9a-f]{13}", assignment.get("serial", ""))
                or not re.fullmatch(r"[0-9a-f]{24}", backing["lunid"])):
            raise ValueError("The private CAM disk has no original image record")
    if (not isinstance(assignment, dict) or set(assignment) != fields
            or assignment["kind"] not in {"guest-disk", "physical-sample", "virtual-disk"}
            or (assignment["transport"] == "camsim") != virtual
            or type(assignment["bytes"]) is not int or assignment["bytes"] <= 0
            or not all(isinstance(assignment[key], str) and assignment[key] for key in ("serial", "transport", "partition_uuid"))
            or UUID.fullmatch(assignment["partition_uuid"]) is None or filesystem not in MIN_BYTES):
        raise ValueError("Supply the assigned disk serial, bytes, transport and GPT partition UUID")
    root = ET.fromstring(raw_geom.removesuffix(b"\0"))
    elements = [element.get("id") for element in root.iter() if element.get("id") is not None]
    known = set(elements)
    if (root.tag != "mesh" or len(known) != len(elements)
            or any(node.get("ref") not in known for node in root.iter() if node.get("ref") is not None)):
        raise ValueError("The native GEOM topology is inconsistent")
    disk_geoms = root.findall("class[name='DISK']/geom")
    disk, disk_geom = match_one(((provider, geom) for geom in disk_geoms
                                 for provider in geom.findall("provider") if provider.findtext("config/ident") == assignment["serial"]),
                                "The assigned serial does not identify exactly one native disk")
    disk_ids = {provider.get("id") for geom in disk_geoms for provider in geom.findall("provider") if provider.get("id")}
    # A GPT table can also appear on the native diskid alias. Count partition
    # UUIDs on their direct DISK parents so aliases cannot supply a second match.
    part, table = match_one(((provider, geom) for geom in root.findall("class[name='PART']/geom")
                             if any(ref.get("ref") in disk_ids for ref in geom.findall("consumer/provider"))
                             for provider in geom.findall("provider")
                             if provider.findtext("config/rawuuid", "").lower() == assignment["partition_uuid"].lower()),
                            "The assigned GPT UUID does not identify exactly one native partition")
    disk_name, part_name = disk.findtext("name", ""), part.findtext("name", "")
    disk_id = disk.get("id")
    disk_size, sector = int(disk.findtext("mediasize", "0")), int(disk.findtext("sectorsize", "0"))
    transport = disk_transport(disk_name, cam)
    extra = {}
    if virtual:
        lun = "FREEBSD " + assignment["backing"]["lunid"]
        if (disk.findtext("config/lunid") != lun or disk.findtext("config/descr") != "FREEBSD CTLDISK"
                or not re.fullmatch(r"da[0-9]+", disk_name) or part_name != disk_name + "p1"
                or len(table.findall("provider")) != 1 or disk_size != MIN_BYTES[filesystem] + 2 * MIB
                or part.findtext("config/offset") != str(MIB) or part.findtext("mediasize") != str(MIN_BYTES[filesystem])):
            raise ValueError("The private CAM disk differs from the original CTL image")
        nodes = match_one((row.split(",") for row in re.findall(r" target 0 lun 0 \(([a-z0-9,]+)\)", cam)
                           if disk_name in row.split(",")), "The private CAM disk lacks one local LUN")
        nodes.remove(disk_name)
        if len(nodes) != 1 or not re.fullmatch(r"pass[0-9]+", nodes[0]):
            raise ValueError("The private disk has unknown CAM devices")
        extra["pass_node"] = "/dev/" + nodes[0]
    if (not NAME.fullmatch(disk_name) or not NAME.fullmatch(part_name) or not disk_id or not part.get("id")
            or disk_name == part_name or disk_geom.findtext("name") != disk_name or table.findtext("name") != disk_name
            or table.findtext("config/scheme") != "GPT" or table.findtext("config/state") != "OK"
            or [node.get("ref") for node in table.findall("consumer/provider")] != [disk_id]
            or disk_size != assignment["bytes"] or transport != assignment["transport"]
            or part.findtext("config/type") not in DATA_TYPES):
        raise ValueError("The assigned device is not a data partition on the specified GPT disk and transport")
    size = int(part.findtext("mediasize", "0"))
    offset = int(part.findtext("config/offset", "-1"))
    start = int(part.findtext("config/start", "-1"))
    end = int(part.findtext("config/end", "-1"))
    first, last = (int(table.findtext("config/" + name, "-1")) for name in ("first", "last"))
    if (sector != 512 or int(part.findtext("sectorsize", "0")) != sector or offset <= 0 or start <= 0 or end < start
            or not 0 < first <= start <= end <= last < disk_size // sector
            or disk_size % sector or offset != start * sector or size != (end - start + 1) * sector
            or size != int(part.findtext("config/length", "0")) or size < MIN_BYTES[filesystem] or offset + size >= disk_size):
        raise ValueError("The assigned partition lacks the required native geometry")

    # A mounted, swapped or shared sibling also makes the disk ineligible.
    related = {disk_id: disk}
    connections = [({ref.get("ref") for ref in geom.findall("consumer/provider")}, geom.findall("provider"))
                   for geom in root.findall("class/geom")]
    for _ in connections:
        children = {node.get("id"): node for parents, providers in connections if parents & related.keys()
                    for node in providers}
        if children.keys() <= related.keys():
            break
        related.update(children)
    sources = {node.findtext("name") for node in related.values()}
    mounted = [line.split() for line in mounts.splitlines()]
    swapped = [line.split() for line in swaps.splitlines()]
    if (part.get("id") not in related or any(name is None for name in sources)
            or any(parents & related.keys() and parents - related.keys() for parents, _ in connections)
            or any(node.findtext("mode") != "r0w0e0" for node in related.values())
            or not any(len(row) == 6 and row[1] == "/" for row in mounted)
            or any(len(row) != 6 for row in mounted)
            or not swapped or swapped[0][:2] != ["Device", "1K-blocks"]
            or any(row and row[0].removeprefix("/dev/") in sources for row in mounted + swapped[1:])):
        raise ValueError("The assigned disk has a mount, swap, holder or unverifiable native inventory")
    return {"medium": assignment["kind"], "disk_id": disk_name, "serial": assignment["serial"], "transport": transport,
            "disk_bytes": disk_size, "parent": "/dev/" + disk_name, "source": "/dev/" + part_name,
            "partition_uuid": assignment["partition_uuid"].lower(), "offset_bytes": offset, "length_bytes": size,
            "sector_bytes": sector, "holders": [], **extra}


def native_output(*argv):
    command = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                             env={"LC_ALL": "C", "PATH": "/sbin:/bin:/usr/sbin:/usr/bin"})
    if command.returncode != 0 or command.stderr or len(command.stdout) > 32 * 1024**2:
        raise ValueError("The native partition inventory is unavailable")
    return command.stdout


def observe(assignment, filesystem):
    def snapshot():
        inventory = partition_record(assignment, filesystem, native_output("/sbin/sysctl", "-b", "kern.geom.confxml"),
                                     native_output("/sbin/camcontrol", "devlist", "-v").decode(),
                                     native_output("/sbin/mount", "-p").decode(),
                                     native_output("/usr/sbin/swapinfo", "-k").decode())
        for field in ("parent", "source", "pass_node") if "pass_node" in inventory else ("parent", "source"):
            path = Path(inventory[field])
            info = path.lstat()
            if path.resolve(strict=True) != path or not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("The original device node is not a canonical administrator device")
            inventory[field + "_identity"] = {"device": info.st_dev, "inode": info.st_ino, "rdev": info.st_rdev}
        if inventory["parent_identity"]["rdev"] == inventory["source_identity"]["rdev"]:
            raise ValueError("The parent disk and partition refer to the same device node")
        if inventory["medium"] == "virtual-disk":
            verify_backing(assignment, online=True)
        return inventory

    if platform.system() != "FreeBSD" or os.geteuid() != 0:
        raise ValueError("Native partition observation requires a FreeBSD administrator")
    original = snapshot()
    if snapshot() != original:
        raise ValueError("The assigned partition identity changed during inspection")
    return original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--filesystem", required=True, choices=MIN_BYTES)
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(16385)
        if not 0 < len(data) <= 16384:
            raise ValueError("The assignment must be a bounded JSON object")
        print(json.dumps(observe(json.loads(data), args.filesystem), sort_keys=True))
    except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
