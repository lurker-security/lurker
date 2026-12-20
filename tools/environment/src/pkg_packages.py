"""Native pkg observations shared by FreeBSD and DragonFly."""

from pathlib import Path
import subprocess

from lurker_lab.common.records import sha256_file


PKG = "/usr/local/sbin/pkg"


def query(argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if check and result.returncode:
        raise RuntimeError(f"native pkg query failed ({result.returncode}): {argv!r}\n{result.stderr[-4000:]}")
    return result


def installed(name):
    result = query([PKG, "query", "%v", name], check=False)
    if result.returncode or not result.stdout.strip():
        return None
    versions = set(result.stdout.strip().splitlines())
    if len(versions) != 1:
        raise RuntimeError(f"multiple installed package versions for {name}")
    return versions.pop()


def repository_state():
    paths = sorted(Path("/var/db/pkg").glob("repo-*.sqlite"))
    return {"configuration": query([PKG, "-vv"]).stdout,
            "catalogs": {str(path): sha256_file(path) for path in paths}}
