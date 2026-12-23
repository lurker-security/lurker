"""Check installed Mac packaging libraries only for a selected DMG build."""

import json
from pathlib import Path
import subprocess
import sys

from lurker_lab.common.records import sha256_file
from lurker_lab.common.runtime_inputs import DMG_PROBE, inputs, RUNTIMES


def inventory(site):
    """Bind only the two packages used by the builder, including any bytecode."""
    directory = Path(site)
    result = {}
    for package in ("ds_store", "mac_alias"):
        root = directory / package
        if root.is_symlink() or not (root / "__init__.py").is_file():
            raise ValueError("missing or linked DMG library: " + package)
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError("invalid file in DMG library: " + str(path))
            if path.is_file():
                result[str(path.relative_to(directory))] = sha256_file(path)
    return result


def packaging_runtime(python, environment, cache):
    kind = "macos-dmg"
    specification = RUNTIMES[kind]
    source = inputs(kind)
    versions = {name: source["packages"][name]["version"] for name in specification["packages"]}
    # A standard Python installation does not need the private installer or its build tools.
    sites = [Path(path) for path in sys.path if Path(path).is_absolute() and Path(path).is_dir()]
    sites.extend(sorted((Path(cache) / specification["role"]).glob("*/site-packages")))
    for site in dict.fromkeys(sites):
        if not (site / "ds_store").is_dir() or site.is_symlink():
            continue
        try:
            files = inventory(site)
            result = subprocess.run([python, "-I", "-B", "-c", DMG_PROBE, str(site)], env=environment,
                                    capture_output=True, timeout=30, check=True)
            actual = json.loads(result.stdout)
            if any(actual.get(name) != version for name, version in versions.items()):
                continue
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        return {"python": python, "site": str(site), "files": files, "versions": versions,
                "context": {"python": {"sha256": sha256_file(Path(python).resolve())}, "inputs": source}}
    return None
