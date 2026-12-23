"""Measure native build capacity before changing packages or host settings."""

import os
from pathlib import Path
import resource
import shutil
import subprocess

from .probes import capability


MEMORY = {
    "Darwin": ("/usr/sbin/sysctl", "hw.memsize"),
    "FreeBSD": ("/sbin/sysctl", "hw.physmem"),
    "NetBSD": ("/sbin/sysctl", "hw.physmem64"),
    "OpenBSD": ("/sbin/sysctl", "hw.physmem"),
    "DragonFly": ("/sbin/sysctl", "hw.physmem"),
}


def processor_memory(system):
    record = {"logical_cpus": os.cpu_count(), "physical_memory_bytes": None}
    try:
        affinity = getattr(os, "sched_getaffinity", None)
        record["available_cpus"] = len(affinity(0)) if affinity else record["logical_cpus"]
        if system == "Linux":
            pages, size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
            if pages <= 0 or size <= 0:
                raise ValueError("native physical memory counters must be positive")
            record.update(physical_memory_bytes=pages * size, memory_source="sysconf:SC_PHYS_PAGES*SC_PAGE_SIZE")
        else:
            program, key = MEMORY[system]
            result = subprocess.run([program, "-n", key], capture_output=True, text=True, check=True,
                                    timeout=30, env=dict(os.environ, LC_ALL="C"))
            if not result.stdout.strip().isdigit() or int(result.stdout) <= 0:
                raise ValueError("native physical memory counter is invalid")
            record.update(physical_memory_bytes=int(result.stdout), memory_source=program + ":" + key)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        record["error"] = str(error)
    if system == "OpenBSD":
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
            record["process_data_limit"] = {
                "soft_bytes": None if soft == resource.RLIM_INFINITY else soft,
                "hard_bytes": None if hard == resource.RLIM_INFINITY else hard,
            }
        except (OSError, ValueError) as error:
            record["process_data_limit_error"] = str(error)
    return record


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


def measure(roots, system, build_jobs, reserve_bytes):
    processor = processor_memory(system)
    base = "/opt/srv/build/lurker" if system == "Darwin" else "/srv/build/lurker"
    paths = roots | {"installation": "/usr/local", "installation_records": base + "/protected/lab",
                     "temporary": roots.get("temp_root", base + "/workspace/tmp")}
    if system == "Darwin":
        paths |= {"application": "/Applications", "native_tools": "/opt/homebrew"}
    required = {name: min(reserve_bytes, 64 * 1024**2) if name in ("temporary", "installation_records") else reserve_bytes
                for name in paths}
    capacity = {}
    for name, path in paths.items():
        try:
            capacity[name] = volume(path)
        except (OSError, ValueError) as error:
            capacity[name] = {"path": path, "error": str(error)}
    cpus = processor.get("available_cpus")
    memory = processor["physical_memory_bytes"]
    ready = (type(cpus) is int and cpus > 0 and type(memory) is int and memory > 0 and build_jobs <= cpus)
    processors = capability("host.build-capacity", {"positive_native_counters": True, "requested_jobs": build_jobs},
                            processor, ready, "Restore native capacity observation or lower build_jobs to the available CPU count.")
    volumes = capability("host.storage-capacity", {"minimum_free_bytes": required},
                         {name: {"path": item["path"], "measured": "free_bytes" in item,
                                 "reserve_available": item.get("free_bytes", -1) >= required[name]}
                          for name, item in capacity.items()},
                         all(item.get("free_bytes", -1) >= required[name] for name, item in capacity.items()),
                         "Provide the required free space on each workspace, temporary, and installation filesystem.")
    return {"processor": processor, "build_jobs": build_jobs, "volumes": capacity}, [processors, volumes]
