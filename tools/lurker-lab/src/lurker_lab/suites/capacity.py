"""Measure additional allocations and reserve space once per filesystem."""

import os
import stat

from lurker_lab.environment.resources import volume


GIB = 1024**3
MIB = 1024**2
RESERVE = 256 * MIB
BUILD_BUDGET = {"source_root": GIB, "work_root": 16 * GIB, "cache_root": 8 * GIB,
                "result_root": 4 * GIB, "installation": 2 * GIB, "temporary": GIB}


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


def allocated_target(path):
    """Count existing owned target blocks, without following symbolic links."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 0
    try:
        root = os.fstat(descriptor)
        if root.st_uid != os.getuid() or root.st_mode & 0o022:
            raise ValueError("Cargo target ownership is unavailable")
        seen = set()

        def count(directory):
            total = 0
            for name in os.listdir(directory):
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    continue
                if info.st_dev != root.st_dev or info.st_uid != root.st_uid:
                    raise ValueError("Cargo target contains an unverified allocation")
                key = (info.st_dev, info.st_ino)
                if key in seen:
                    continue
                seen.add(key)
                total += info.st_blocks * 512
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        total += count(child)
                    finally:
                        os.close(child)
                elif not stat.S_ISREG(info.st_mode):
                    raise ValueError("Cargo target contains a special file")
            return total

        return count(descriptor)
    finally:
        os.close(descriptor)


def build_capacity(roots):
    paths = roots | {"installation": "/usr/local", "temporary": "/tmp"}
    observations, filesystems = {}, {}
    for name, required in BUILD_BUDGET.items():
        try:
            observed = volume(paths[name])
            observations[name] = observed | {"required_bytes": required}
            device = str(observed["filesystem_device"])
            group = filesystems.setdefault(device, {"paths": [], "required_bytes": 0,
                                                    "free_bytes": observed["free_bytes"]})
            group["paths"].append(name)
            group["required_bytes"] += required
            group["free_bytes"] = min(group["free_bytes"], observed["free_bytes"])
        except (OSError, ValueError, KeyError):
            observations[name] = {"path": paths.get(name), "required_bytes": required, "error": "capacity-unavailable"}
    for group in filesystems.values():
        group["ready"] = group["free_bytes"] >= group["required_bytes"]
    ready = (all("free_bytes" in record for record in observations.values())
             and all(group["ready"] for group in filesystems.values()))
    return {"schema": 1, "ready": ready, "paths": observations, "filesystems": filesystems}
