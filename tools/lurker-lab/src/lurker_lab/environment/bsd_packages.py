"""Query the native NetBSD and OpenBSD binary package catalogs."""

import hashlib
import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import sha256_file


PKGIN = "/usr/pkg/bin/pkgin"
OPENBSD_INFO = "/usr/sbin/pkg_info"
NETBSD_INFO = "/usr/pkg/sbin/pkg_info"
AVAILABLE = None


def query(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, env=dict(os.environ, LC_ALL="C"))
    if result.returncode:
        raise RuntimeError(f"native BSD package query failed: {argv!r}\n{(result.stderr or result.stdout)[-4000:]}")
    return result.stdout


def one_version(names, name, *, required):
    pattern = re.compile(re.escape(name) + r"-([0-9].*)")
    versions = set()
    for line in names.splitlines():
        fields = line.split()
        if fields:
            match = pattern.fullmatch(fields[0])
            if match:
                versions.add(match[1])
    if not versions and not required:
        return None
    if len(versions) != 1:
        raise ValueError(f"missing or ambiguous BSD package version for {name}")
    return versions.pop()


def installed(manager, name):
    argv = [NETBSD_INFO, "-e", "*"] if manager == "pkgin" else [OPENBSD_INFO, "-q"]
    return one_version(query(argv), name, required=False)


def netbsd_available(sudo):
    global AVAILABLE
    if AVAILABLE is None:
        AVAILABLE = query([sudo, "-n", PKGIN, "avail"])
    return AVAILABLE


def candidate(manager, name, sudo):
    names = netbsd_available(sudo) if manager == "pkgin" else query([OPENBSD_INFO, "-Q", name])
    return one_version(names, name, required=True)


def repository_state(manager, sudo):
    if manager == "pkgin":
        available = netbsd_available(sudo)
        config = Path("/usr/pkg/etc/pkgin/repositories.conf")
        return {"available_sha256": hashlib.sha256(available.encode()).hexdigest(),
                "repositories": config.read_text(), "configuration_sha256": sha256_file(config)}
    config = Path("/etc/installurl")
    return {"installurl": config.read_text(), "configuration_sha256": sha256_file(config),
            "release": query(["/bin/uname", "-r"])}
