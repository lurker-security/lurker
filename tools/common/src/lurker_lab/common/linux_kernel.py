"""Observe the running Linux cohort without loading or changing kernel modules."""

import gzip
import os
from pathlib import Path
import subprocess

from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.checks.probes import capability
from lurker_lab.common.recipes.component_proof import trusted_path


MODULES = ("dm_crypt", "btrfs", "ext4", "xfs", "exfat", "vfat", "fuse", "ufs", "ntfs3", "hammer2", "zfs", "apfs")
EXPERIMENTAL = {"ufs", "hammer2", "apfs"}


def matching_release(vermagic, release):
    fields = vermagic.split()
    return bool(fields) and fields[0] == release


def headers(release):
    root = Path("/lib/modules") / release / "build"
    marker = root / "include/config/kernel.release"
    observed = {"path": str(root), "release": None}
    try:
        trusted_path(marker)
        observed.update(release=marker.read_text().strip(), sha256=sha256_file(marker))
    except (OSError, ValueError) as error:
        observed["error"] = str(error)
    return capability("kernel.matching-headers", {"release": release}, observed, observed["release"] == release,
                      "Install the prepared native headers for the running kernel cohort.")


def module(name, release, modinfo):
    if name not in MODULES:
        raise ValueError("unrecognized native kernel module")
    observed = {"name": name, "modinfo": str(modinfo) if modinfo else None, "loaded": Path("/sys/module", name).is_dir()}
    experimental = name in EXPERIMENTAL
    ready = False
    try:
        if modinfo is None:
            raise ValueError("administrator-controlled modinfo is unavailable")
        trusted_path(modinfo)
        fields = ("filename", "vermagic", "srcversion") if experimental else ("filename",)
        for field in fields:
            result = subprocess.run([str(modinfo), "-k", release, "-F", field, name], capture_output=True,
                                    text=True, timeout=30, check=True, env=dict(os.environ, LC_ALL="C"))
            observed[field] = result.stdout.strip()
        if not experimental:
            # The distro owns module compatibility. Ask kmod for availability only.
            path = Path(observed["filename"])
            ready = observed["filename"] == "(builtin)" or (path.is_absolute() and path.is_file())
        elif observed["filename"] == "(builtin)":
            # modinfo resolves this identity from the selected cohort's builtin inventory.
            inventory = Path("/lib/modules") / release / "modules.builtin"
            trusted_path(inventory)
            entries = inventory.read_text().splitlines()
            ready = any(Path(entry).name.replace("-", "_") == name + ".ko" for entry in entries)
            observed["builtin_inventory_sha256"] = sha256_file(inventory)
        else:
            path = Path(observed["filename"])
            if not path.is_absolute():
                raise ValueError("native module filename must be absolute")
            cohort = (Path("/lib/modules") / release).resolve(strict=True)
            trusted_path(path)
            ready = path.is_file() and path.resolve(strict=True).is_relative_to(cohort) and matching_release(observed["vermagic"], release)
            observed["sha256"] = sha256_file(path)
        source = Path("/sys/module") / name / "srcversion"
        if experimental and source.exists():
            observed["loaded_srcversion"] = source.read_text().strip()
            ready = ready and bool(observed["srcversion"]) and observed["loaded_srcversion"] == observed["srcversion"]
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        observed["error"] = str(error)
    if not experimental:
        return capability("kernel.module." + name, {"available": True}, observed, ready,
                          "Provide the distribution's " + name + " driver for the running kernel.")
    return capability("kernel.module." + name, {"installed_cohort": release, "loaded_source_matches_when_exposed": True},
                      observed, ready, "Install the approved module for the running kernel and reconcile the loaded cohort.")


def ufs_boot_configuration(path=Path("/proc/config.gz")):
    """Record boot-time Kconfig separately from a site-supplied module."""
    keys = ("CONFIG_UFS_FS", "CONFIG_UFS_FS_WRITE")
    observed = dict.fromkeys(keys)
    try:
        open_config = gzip.open if Path(path).suffix == ".gz" else open
        with open_config(path, "rb") as stream:
            config = stream.read(2 * 1024**2 + 1)
        if len(config) > 2 * 1024**2:
            return {"source": str(path), "available": False, "options": observed}
        for line in config.decode("ascii").splitlines():
            for key in keys:
                if line == "# " + key + " is not set":
                    observed[key] = "n"
                elif line.startswith(key + "="):
                    value = line.removeprefix(key + "=")
                    if value in ("y", "m", "n"):
                        observed[key] = value
    except (OSError, EOFError, UnicodeError):
        return {"source": str(path), "available": False, "options": dict.fromkeys(keys)}
    return {"source": str(path), "available": True, "options": observed}


def probe(identity, journal, *, required=None):
    if identity.system != "Linux":
        return []
    modinfo = next((path for path in map(Path, ("/usr/sbin/modinfo", "/sbin/modinfo", "/usr/bin/modinfo"))
                    if path.is_file() and os.access(path, os.X_OK)), None)
    records = [headers(identity.release)] if required is None else []
    for name in MODULES:
        if required is not None and "kernel.module." + name not in required:
            continue
        row = module(name, identity.release, modinfo)
        if name == "ufs":
            config = ufs_boot_configuration()
            if not config["available"]:
                config = ufs_boot_configuration(Path("/lib/modules") / identity.release / "build/.config")
            row["observed"]["boot_configuration"] = config
        records.append(row)
    atomic_json(Path(journal) / "linux-kernel.json", {"schema": 1, "release": identity.release, "capabilities": records,
                                                   "scope": "Native driver availability and experimental module identity."})
    return records
