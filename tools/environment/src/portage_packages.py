"""Resolve Gentoo atoms with the native Portage interpreter and policy."""

import os
from pathlib import Path
import subprocess

from lurker_lab.common.records import sha256_file


EMERGE = "/usr/bin/emerge"
PORTAGEQ = "/usr/bin/portageq"
NATIVE_PYTHON = "/usr/bin/python3"


def query(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, env=dict(os.environ, LC_ALL="C"))
    if result.returncode:
        raise RuntimeError(f"Portage query failed: {argv!r}\n{(result.stderr or result.stdout)[-4000:]}")
    return result.stdout.strip()


def installed(name):
    return query([PORTAGEQ, "best_version", "/", name]) or None


def candidate(name):
    code = "import portage,sys; print(portage.db[portage.root]['porttree'].dbapi.xmatch('bestmatch-visible',sys.argv[1]))"
    version = query([NATIVE_PYTHON, "-c", code, name])
    if not version:
        raise ValueError(f"no visible native Gentoo package for {name}")
    return version


def repository_state():
    repositories = {}
    for name in query([PORTAGEQ, "get_repos", "/"]).split():
        root = Path(query([PORTAGEQ, "get_repo_path", "/", name]))
        paths = [root / "metadata/timestamp.chk", root / "metadata/layout.conf", root / "profiles/repo_name"]
        repositories[name] = {"path": str(root), "inputs": {str(path): sha256_file(path) for path in paths if path.is_file()}}
    paths = [Path("/etc/portage/make.conf")]
    paths += sorted(Path("/etc/portage/package.use").glob("*"))
    paths += sorted(Path("/etc/portage/package.accept_keywords").glob("*"))
    return {"repositories": repositories, "configuration": {str(path): sha256_file(path) for path in paths if path.is_file()}}
