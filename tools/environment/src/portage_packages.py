"""Check installed Gentoo atoms and plan missing package USE flags."""

import os
from pathlib import Path
import stat
import subprocess


PORTAGEQ = "/usr/bin/portageq"


def query(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, env=dict(os.environ, LC_ALL="C"))
    if result.returncode:
        raise RuntimeError(f"Portage query failed: {argv!r}\n{(result.stderr or result.stdout)[-4000:]}")
    return result.stdout.strip()


def installed(name):
    return query([PORTAGEQ, "best_version", "/", name]) or None


def use_atom(package, flags):
    return f"{package}[{','.join(flags)}]"


def missing_use(requirements):
    return [atom for package, flags in requirements.items()
            if not installed(atom := use_atom(package, flags))]


def use_file(path=Path("/etc/portage/package.use")):
    # Portage accepts a single file or a directory of files.
    for candidate in (path, path / "zz-lurker-lab"):
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if info.st_uid or info.st_mode & 0o022:
            raise ValueError(f"Unprotected Portage settings at {candidate}")
        if stat.S_ISREG(info.st_mode):
            return candidate
        if candidate != path or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Unexpected Portage settings path {candidate}")
    return path / "zz-lurker-lab"


def use_plan(requirements, *, upgrade=False):
    # Ansible uses the native Python so Portage can resolve profile and site defaults.
    import portage

    trees = portage.db["/"]
    repo = trees["porttree"].dbapi
    current = trees["vartree"].dbapi
    settings = portage.config(clone=portage.settings)
    lines, rebuild = [], []
    for package, flags in requirements.items():
        atom = use_atom(package, flags)
        if current.match(atom):
            if not upgrade:
                continue
        elif current.match(package):
            rebuild.append(atom)
        version = portage.best(repo.match(package))
        if not version:
            raise ValueError(f"No visible Gentoo package for {package}")
        settings.setcpv(version, mydb=repo)
        enabled = set(settings["PORTAGE_USE"].split())
        missing = [flag for flag in flags if flag not in enabled]
        if missing:
            available = {flag.lstrip("+-") for flag in repo.aux_get(version, ["IUSE"])[0].split()}
            if not set(missing) <= available - settings.usemask:
                raise ValueError(f"Unavailable or masked USE flags for {version}: {missing}")
            lines.append(" ".join([package, *missing]))
    return {"lines": lines, "destination": str(use_file()) if lines else None, "rebuild": rebuild}


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(use_plan(json.loads(sys.argv[1]), upgrade=json.loads(sys.argv[2]))))
