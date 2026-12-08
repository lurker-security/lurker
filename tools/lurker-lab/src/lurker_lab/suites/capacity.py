"""Admit a native build only when each filesystem has its combined budget."""

from lurker_lab.environment.resources import volume


GIB = 1024**3
BUILD_BUDGET = {"source_root": GIB, "work_root": 16 * GIB, "cache_root": 8 * GIB,
                "result_root": 4 * GIB, "installation": 2 * GIB, "temporary": GIB}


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
