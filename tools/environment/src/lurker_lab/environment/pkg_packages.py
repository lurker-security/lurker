"""Native pkg observations shared by FreeBSD and DragonFly."""

from pathlib import Path
import subprocess
import sys

from lurker_lab.common.records import sha256_file


PKG = "/usr/local/sbin/pkg"


def query(argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if check and result.returncode:
        raise RuntimeError(f"native pkg query failed ({result.returncode}): {argv!r}\n{result.stderr[-4000:]}")
    return result


def versions_for(name, *, remote):
    # The main ports and kmods catalogs can target different FreeBSD minor releases.
    module = sys.platform.startswith("freebsd") and name in ("pefs-kmod", "hammer2")
    command = [PKG, "rquery", "-U"] if remote else [PKG, "query"]
    result = query([*command, "%v\t%At\t%Av" if module else "%v", name], check=remote)
    if result.returncode:
        return set()
    lines = result.stdout.splitlines()
    if not module:
        return set(lines)
    release = query(["/sbin/sysctl", "-n", "kern.osreldate"]).stdout.strip()
    rows = (line.split("\t", 2) for line in lines)
    return {version for version, key, value in rows if key == "FreeBSD_version" and value == release}


def installed(name):
    versions = versions_for(name, remote=False)
    if not versions:
        return None
    if len(versions) != 1:
        raise RuntimeError(f"multiple installed package versions for {name}")
    return versions.pop()


def candidate(name):
    versions = versions_for(name, remote=True)
    if len(versions) != 1:
        raise RuntimeError(f"missing or ambiguous native package candidate for {name}")
    return versions.pop()


def repository_state():
    paths = sorted(Path("/var/db/pkg").glob("repo-*.sqlite"))
    return {"configuration": query([PKG, "-vv"]).stdout,
            "catalogs": {str(path): sha256_file(path) for path in paths}}
