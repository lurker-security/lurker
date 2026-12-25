"""Read native mount and block identity without changing storage."""

from pathlib import Path
import re


def linux_mount_type(filesystem):
    return {"fat32": "vfat", "ufs1": "ufs"}.get(filesystem, filesystem)


def mount_inventory(content):
    rows = []
    for line in content.splitlines():
        fields = line.split()
        try:
            separator = fields.index("-")
        except ValueError as error:
            raise ValueError("native mount record lacks its separator") from error
        if separator < 6 or len(fields) != separator + 4 or not fields[0].isdigit() or not fields[1].isdigit():
            raise ValueError("native mount record is incomplete")
        device = fields[2].split(":")
        if len(device) != 2 or any(not item.isdigit() for item in device):
            raise ValueError("native mount has an invalid device identity")
        rows.append({"id": int(fields[0]), "parent": int(fields[1]), "device": fields[2], "root": fields[3],
                     "mountpoint": fields[4], "options": sorted(fields[5].split(",")), "optional": sorted(fields[6:separator]),
                     "filesystem": fields[separator + 1], "source": fields[separator + 2],
                     "super_options": sorted(fields[separator + 3].split(","))})
    if not rows or len({row["id"] for row in rows}) != len(rows):
        raise ValueError("native mount inventory is empty or ambiguous")
    return sorted(rows, key=lambda row: row["id"])


def storage_state(proc="/proc", sys="/sys"):
    proc, sys = Path(proc), Path(sys)
    mounts = mount_inventory((proc / "self/mountinfo").read_text())
    devices = []
    directory = sys / "class/block"
    if not directory.is_dir():
        raise ValueError("native block inventory is unavailable")
    for path in sorted(directory.iterdir()):
        values = {name: (path / name).read_text().strip() for name in ("dev", "size", "ro")}
        if any(not value.isdigit() for value in values["dev"].split(":")) or len(values["dev"].split(":")) != 2:
            raise ValueError("native block device number is invalid")
        if not values["size"].isdigit() or values["ro"] not in {"0", "1"}:
            raise ValueError("native block geometry is invalid")
        partition = (path / "partition").read_text().strip() if (path / "partition").is_file() else None
        if partition is not None and not partition.isdigit():
            raise ValueError("native partition identity is invalid")
        devices.append({"name": path.name, "native_path": str(path.resolve(strict=True)), "device": values["dev"],
                        "sectors_512": int(values["size"]), "read_only": values["ro"] == "1",
                        "partition": int(partition) if partition is not None else None})
    if not devices:
        raise ValueError("native block inventory is empty")
    return {"schema": 1, "mount_namespace": (proc / "self/ns/mnt").readlink().as_posix(), "mounts": mounts, "devices": devices}


def _unattached_loop(device, sys):
    name = device["name"]
    number = device["device"]
    if (re.fullmatch(r"loop(?:0|[1-9][0-9]{0,6})", name) is None
            or re.fullmatch(r"7:(?:0|[1-9][0-9]{0,6})", number) is None
            or device["sectors_512"] != 0 or device["partition"] is not None):
        return False
    native = sys / "devices/virtual/block" / name
    if (device["native_path"] != str(native)
            or (sys / "class/block" / name).resolve(strict=True) != native
            or (sys / "dev/block" / number).resolve(strict=True) != native
            or (native / "dev").read_text().strip() != number
            or (native / "size").read_text().strip() != "0"
            or (native / "ro").read_text().strip() != str(int(device["read_only"]))
            or any((native / "holders").iterdir()) or any((native / "slaves").iterdir())):
        return False
    # Linux publishes this attribute group only while a loop backing is configured.
    try:
        (native / "loop").lstat()
    except FileNotFoundError:
        return True
    return False


def activated_binfmt(before, after):
    """Match one kernel mount on the original systemd automount."""
    target = "/proc/sys/fs/binfmt_misc"
    old = [row for row in before if row["mountpoint"] == target]
    new = [row for row in after if row["mountpoint"] == target and row not in old]
    if len(old) != 1 or len(new) != 1:
        return False
    parent, child = old[0], new[0]
    return (parent["filesystem"] == "autofs" and parent["source"] == "systemd-1" and parent["root"] == "/"
            and child["filesystem"] == child["source"] == "binfmt_misc" and child["root"] == "/"
            and child["parent"] == parent["id"] and re.fullmatch(r"0:[0-9]+", child["device"]) is not None
            and {"nodev", "noexec", "nosuid"}.issubset(child["options"])
            and [row for row in after if row != child] == before)


def storage_restored(before, after, sys="/sys"):
    """Keep all mounts and devices except an activated binfmt service and new idle loops."""
    if before.get("valid") is not True or after.get("valid") is not True:
        return False
    if before == after:
        return True
    sys = Path(sys)
    try:
        if before["mounts"] != after["mounts"]:
            if not activated_binfmt(before["mounts"], after["mounts"]):
                return False
            after = after | {"mounts": before["mounts"]}
        names = {row["name"] for row in before["devices"]}
        existing = [row for row in after["devices"] if row["name"] in names]
        if before != (after | {"devices": existing}):
            return False
        mounted = {row["device"] for row in after["mounts"]}
        return all(row["device"] not in mounted and _unattached_loop(row, sys)
                   for row in after["devices"] if row["name"] not in names)
    except (OSError, ValueError, KeyError, TypeError):
        return False
