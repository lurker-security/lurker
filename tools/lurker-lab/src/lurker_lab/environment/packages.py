"""Freeze native package choices before changing the installed package state."""

import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import atomic_json, sha256_file


def command(argv, *, check=True, timeout=120):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive"))
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {argv!r}\n{result.stderr[-4000:]}")
    return result


def apt_installed(name):
    result = command(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", name], check=False)
    status, separator, version = result.stdout.partition("\t")
    return version.strip() if result.returncode == 0 and separator and status == "ii " else None


def apt_candidate(name):
    result = command(["/usr/bin/apt-cache", "policy", name])
    match = re.search(r"^\s*Candidate: (\S+)$", result.stdout, re.MULTILINE)
    if not match or match[1] == "(none)":
        raise RuntimeError(f"no native package candidate for {name}")
    return match[1]


def apt_repository_state():
    paths = [Path("/etc/apt/sources.list")]
    paths += sorted(Path("/etc/apt/sources.list.d").glob("*"))
    paths += sorted(Path("/etc/apt/mirrors").glob("*"))
    return {"policy": command(["/usr/bin/apt-cache", "policy"]).stdout,
            "sources": {str(path): sha256_file(path) for path in paths if path.is_file()}}


def prepare_packages(profile, sudo, journal, *, apply):
    """Save the selected versions and original state before the first install."""
    if profile["manager"] != "apt":
        raise ValueError(f"native package adapter is unavailable: {profile['manager']}")
    journal = Path(journal)
    before = {name: apt_installed(name) for name in profile["packages"]}
    missing = [name for name, version in before.items() if version is None]
    if missing and apply:
        update = command([sudo, "-n", "/usr/bin/apt-get", "update"], timeout=600)
        (journal / "apt-update.log").write_text(update.stdout + update.stderr)
    selected = {name: version or apt_candidate(name) for name, version in before.items()}
    lock = {"schema": 1, "profile_sha256": profile["sha256"], "manager": "apt",
            "packages": selected, "repository": apt_repository_state()}
    atomic_json(journal / "dependency-lock.json", lock)
    changes = []
    if missing and apply:
        proposed = {"id": "native-packages", "owner": "root", "before": before,
                    "requested": {name: selected[name] for name in missing}, "status": "started"}
        atomic_json(journal / "packages-step.json", proposed)
        result = command([sudo, "-n", "/usr/bin/env", "DEBIAN_FRONTEND=noninteractive",
                          "/usr/bin/apt-get", "install", "-y", "--no-install-recommends",
                          *[name + "=" + selected[name] for name in missing]], timeout=3600)
        (journal / "apt-install.log").write_text(result.stdout + result.stderr)
        observed = {name: apt_installed(name) for name in missing}
        if observed != proposed["requested"]:
            raise RuntimeError("installed native package versions differ from the frozen lock")
        proposed.update(observed=observed, status="ready")
        atomic_json(journal / "packages-step.json", proposed)
        changes.append(proposed)
    return lock, changes, missing
