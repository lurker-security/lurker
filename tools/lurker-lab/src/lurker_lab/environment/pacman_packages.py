"""Read and freeze Arch package versions from the native sync databases."""

import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import sha256_file


PACMAN = "/usr/bin/pacman"


def query(argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120, env=dict(os.environ, LC_ALL="C"))
    if check and result.returncode:
        raise RuntimeError(f"pacman query failed: {result.stderr[-4000:]}")
    return result


def installed(name):
    result = query([PACMAN, "-Q", name], check=False)
    if result.returncode:
        return None
    observed, version = result.stdout.strip().split(maxsplit=1)
    if observed != name:
        raise ValueError("pacman returned a different package")
    return version


def candidate(name):
    result = query([PACMAN, "-Si", name])
    versions = set(re.findall(r"^Version\s*:\s*(\S+)$", result.stdout, re.MULTILINE))
    if len(versions) != 1:
        raise ValueError(f"missing or ambiguous Arch package candidate for {name}")
    return versions.pop()


def repository_state():
    paths = [Path("/etc/pacman.conf"), Path("/etc/pacman.d/mirrorlist")]
    paths += sorted(Path("/var/lib/pacman/sync").glob("*.db"))
    return {"configuration": query(["/usr/bin/pacman-conf"]).stdout,
            "inputs": {str(path): sha256_file(path) for path in paths if path.is_file()}}
