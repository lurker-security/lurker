"""Read the installed NetBSD and OpenBSD package sets."""

import re

from .packages import command


OPENBSD_INFO = "/usr/sbin/pkg_info"
NETBSD_INFO = "/usr/pkg/sbin/pkg_info"


def openssl_branch(versions):
    # Compare the upstream release only, never order native package revisions.
    releases = {}
    for version in versions:
        match = re.fullmatch(r"([0-9]+[.][0-9]+[.][0-9]+)(?:p[0-9]+)?(?:v[0-9]+)?", version)
        if not match:
            raise ValueError("unknown OpenBSD OpenSSL release " + version)
        releases.setdefault(tuple(map(int, match[1].split("."))), []).append(version)
    selected = releases[max(releases)]
    if len(selected) != 1:
        raise ValueError("ambiguous OpenBSD OpenSSL package revision")
    return selected[0]


def inventory(manager, names):
    argv = [NETBSD_INFO, "-e", "*"] if manager == "pkgin" else [OPENBSD_INFO, "-q"]
    versions = {name: set() for name in names}
    for line in command(argv).stdout.splitlines():
        if line.strip():
            name, _, version = line.split()[0].rpartition("-")
            if name in versions:
                versions[name].add(version)
    return {name: openssl_branch(found) if manager == "pkg_add" and name == "openssl" and len(found) > 1
            else " ".join(sorted(found)) or None for name, found in versions.items()}
