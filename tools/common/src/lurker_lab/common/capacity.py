"""Measure aggregate space demand once per filesystem without altering storage."""

from pathlib import Path
import shutil


def volume(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("capacity measurement requires an absolute path")
    existing = path
    while not existing.exists():
        if existing.is_symlink():
            raise ValueError("capacity measurement found a dangling symbolic link")
        existing = existing.parent
    existing = existing.resolve(strict=True)
    if not existing.is_dir():
        raise ValueError("capacity measurement requires a directory")
    usage = shutil.disk_usage(existing)
    return {"path": str(path), "measured_at": str(existing), "filesystem_device": existing.stat().st_dev,
            "total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free}


GIB = 1024**3
MIB = 1024**2
RESERVE = 256 * MIB


def allocation_capacity(allocations, *, reserve=RESERVE):
    """Group (absolute path, additional bytes) requests by native device."""
    observations, filesystems = {}, {}
    for name, (path, required) in allocations.items():
        if type(required) is not int or required < 0:
            raise ValueError("additional allocation must be a nonnegative byte count")
        try:
            observed = volume(path)
            observations[name] = observed | {"additional_bytes": required}
            group = filesystems.setdefault(str(observed["filesystem_device"]), {
                "paths": [], "additional_bytes": 0, "reserve_bytes": reserve,
                "free_bytes": observed["free_bytes"]})
            group["paths"].append(name)
            group["additional_bytes"] += required
            group["free_bytes"] = min(group["free_bytes"], observed["free_bytes"])
        except (OSError, ValueError):
            observations[name] = {"path": str(path), "additional_bytes": required, "error": "capacity-unavailable"}
    for group in filesystems.values():
        group["required_bytes"] = group["additional_bytes"] + group["reserve_bytes"]
        group["ready"] = group["free_bytes"] >= group["required_bytes"]
    return {"schema": 1, "ready": (all("free_bytes" in item for item in observations.values())
                                    and all(item["ready"] for item in filesystems.values())),
            "paths": observations, "filesystems": filesystems}
