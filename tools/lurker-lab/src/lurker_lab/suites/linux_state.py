"""Read native mount and block identity without changing storage."""

from pathlib import Path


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
