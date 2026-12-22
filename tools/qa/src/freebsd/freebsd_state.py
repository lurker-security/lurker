"""Read native FreeBSD mount and GEOM topology for the CLI smoke case."""

import argparse
import hashlib
from pathlib import Path
import platform
import re
import subprocess
import xml.etree.ElementTree as ET

from lurker_lab.common.records import atomic_json


def parse_mounts(content):
    result = []
    for line in content.splitlines():
        parts = line.split()
        if len(parts) != 6 or not parts[1].startswith("/") or not parts[4].isdigit() or not parts[5].isdigit():
            raise ValueError("native FreeBSD mount table is malformed")
        if any(re.search(r"\\(?![0-7]{3})", field) for field in parts[:4]):
            raise ValueError("native FreeBSD mount table contains an ambiguous escape")
        result.append({"source": parts[0], "target": parts[1], "type": parts[2], "flags": sorted(parts[3].split(",")),
                       "dump": int(parts[4]), "pass": int(parts[5])})
    if not result or not any(row["target"] == "/" for row in result):
        raise ValueError("native FreeBSD mount inventory lacks its root filesystem")
    return result


def parse_geom(content):
    if len(content) > 32 * 1024**2:
        raise ValueError("native GEOM inventory exceeds its size limit")
    # sysctl -b returns this native string with its final C terminator.
    content = content.removesuffix(b"\0")
    root = ET.fromstring(content)
    if root.tag != "mesh" or not root.findall("class") or not root.findall(".//provider"):
        raise ValueError("native GEOM inventory lacks its provider topology")
    ids = [item.attrib["id"] for item in root.iter() if "id" in item.attrib]
    if len(ids) != len(set(ids)):
        raise ValueError("native GEOM inventory has duplicate object identities")
    if any(item.attrib["ref"] not in ids for item in root.iter() if "ref" in item.attrib):
        raise ValueError("native GEOM inventory has unresolved object references")
    # Preserve geometry, configuration and stable kernel object identities.
    return {"sha256": hashlib.sha256(content).hexdigest(), "xml": content.decode("utf-8", errors="strict"),
            "objects": len(ids)}


GELI_ZFS_KEY = "freebsd/V01/geli/zfs/inner/file/mixed/cli/passphrase/aes/default"


def storage_restored(before, after, *, zfs=False):
    """Permit only newly loaded, unused classes for this fixture."""
    if before.get("valid") is not True or after.get("valid") is not True:
        return False
    if before == after:
        return True
    if {name: value for name, value in before.items() if name != "geom"} != {
            name: value for name, value in after.items() if name != "geom"}:
        return False
    try:
        original = ET.fromstring(before["geom"]["xml"])
        current = ET.fromstring(after["geom"]["xml"])
        if original.tag != "mesh" or current.tag != "mesh":
            return False
        existing = {row.findtext("name") for row in original.findall("class")}
        added = [row for row in current.findall("class") if row.findtext("name") not in existing]
        names = {row.findtext("name") for row in added}
        pair = {"ZFS::ZVOL", "ZFS::VDEV"}
        if not added or len(names) != len(added):
            return False
        if names != {"ELI"} and not (zfs and names - {"ELI"} == pair):
            return False
        for row in added:
            if (len(row) != 1 or set(row.attrib) != {"id"} or len(row[0]) or row[0].attrib
                    or any(item.get("ref") == row.get("id") for item in current.iter())):
                return False
            current.remove(row)
        return ET.tostring(original) == ET.tostring(current)
    except (KeyError, TypeError, ET.ParseError):
        return False


def _assigned_alias_topology(observation, partition):
    record = observation["geom"]
    if parse_geom(record["xml"].encode("utf-8")) != record:
        raise ValueError("native GEOM evidence does not match its XML")
    root = ET.fromstring(record["xml"])
    disk = partition["disk_id"]
    part = Path(partition["source"]).name
    if not part.startswith(disk) or re.fullmatch(r"p[1-9][0-9]*", part[len(disk):]) is None:
        raise ValueError("the assigned GEOM source is not a partition of its disk")
    disk_alias = "diskid/DISK-" + partition["serial"]
    part_alias = disk_alias + part[len(disk):]
    uuid_alias = "gptid/" + partition["partition_uuid"]
    aliases = {"PART": {disk_alias}, "LABEL": {disk, part}, "DEV": {disk_alias, part_alias, uuid_alias}}
    identifiers = {}
    for category in root.findall("class"):
        names = aliases.get(category.findtext("name"), ())
        for geom in category.findall("geom"):
            if geom.findtext("name") in names:
                for item in geom.iter():
                    if "id" in item.attrib:
                        identifiers[item.attrib["id"]] = f"assigned-alias-{len(identifiers)}"
    if set(identifiers.values()) & {item.get("id") for item in root.iter()}:
        raise ValueError("native GEOM object identity conflicts with an assigned alias")
    for item in root.iter():
        for attr in ("id", "ref"):
            if item.get(attr) in identifiers:
                item.set(attr, identifiers[item.get(attr)])
    return ET.tostring(root)


def assigned_partition_restored(before, after, partition):
    """Compare the storage graph after FreeBSD recreates the assigned disk's aliases."""
    if before.get("valid") is not True or after.get("valid") is not True:
        return False
    if {name: value for name, value in before.items() if name != "geom"} != {
            name: value for name, value in after.items() if name != "geom"}:
        return False
    try:
        return _assigned_alias_topology(before, partition) == _assigned_alias_topology(after, partition)
    except (KeyError, TypeError, ValueError, ET.ParseError):
        return False


def observe(sudo):
    if platform.system() != "FreeBSD" or not Path(sudo).is_absolute():
        raise ValueError("this storage observer requires native FreeBSD and its resolved sudo")
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
    # The enclosing Case command owns the 30-second deadline and any live child.
    mounts = subprocess.run(["/sbin/mount", "-p"], stdin=subprocess.DEVNULL, capture_output=True, env=environment)
    geom = subprocess.run([sudo, "-n", "/sbin/sysctl", "-b", "kern.geom.confxml"], stdin=subprocess.DEVNULL, capture_output=True, env=environment)
    if mounts.returncode != 0 or mounts.stderr or geom.returncode != 0 or geom.stderr:
        raise ValueError("native FreeBSD mount or GEOM observation is unavailable")
    if len(mounts.stdout) > 1024**2:
        raise ValueError("native FreeBSD mount table exceeds its size limit")
    return {"schema": 1, "valid": True, "mounts": parse_mounts(mounts.stdout.decode("utf-8", errors="strict")), "geom": parse_geom(geom.stdout)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sudo", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output.exists() or args.output.is_symlink():
        parser.error("native storage output must be a new file")
    try:
        result, code = observe(args.sudo), 0
    except (OSError, ValueError, ET.ParseError) as error:
        result, code = {"schema": 1, "valid": False, "error": str(error)}, 1
    atomic_json(args.output, result)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
