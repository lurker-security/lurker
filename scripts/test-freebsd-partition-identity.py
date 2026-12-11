#!/usr/bin/env python3
"""Read the identity of one explicitly assigned FreeBSD data partition."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET


UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
DATA_TYPES = {"freebsd", "freebsd-ufs", "freebsd-zfs", "linux-data", "ms-basic-data"}
MIN_BYTES = dict.fromkeys(("xfs", "ufs1", "ufs2", "ext4", "hammer2", "exfat", "ntfs", "zfs"), 512 * 1024**2)
MIN_BYTES["btrfs"] = 4 * 1024**3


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
    mapping = {"umass-sim": "usb", "vtscsi": "virtio-scsi", "ahcich": "sata", "ata": "ata"}
    return mapping.get(matches[0]) if len(matches) == 1 else None


def partition_record(assignment, filesystem, raw_geom, cam, mounts, swaps):
    fields = {"kind", "serial", "bytes", "transport", "partition_uuid"}
    if (not isinstance(assignment, dict) or set(assignment) != fields
            or assignment["kind"] not in {"guest-disk", "physical-sample"}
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
            "sector_bytes": sector, "holders": []}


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
        for field in ("parent", "source"):
            path = Path(inventory[field])
            info = path.lstat()
            if path.resolve(strict=True) != path or not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("The original device node is not a canonical administrator device")
            inventory[field + "_identity"] = {"device": info.st_dev, "inode": info.st_ino, "rdev": info.st_rdev}
        if inventory["parent_identity"]["rdev"] == inventory["source_identity"]["rdev"]:
            raise ValueError("The parent disk and partition refer to the same device node")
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
