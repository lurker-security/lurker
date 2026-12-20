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


def package_versions(names, name):
    pattern = re.compile(re.escape(name) + r"-([0-9].*)")
    versions = set()
    for line in names.splitlines():
        fields = line.split()
        if fields:
            match = pattern.fullmatch(fields[0])
            if match:
                versions.add(match[1])
    return versions


def one_version(names, name, *, required):
    versions = package_versions(names, name)
    if not versions and not required:
        return None
    if len(versions) != 1:
        raise ValueError(f"missing or ambiguous BSD package version for {name}")
    return versions.pop()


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


def installed(manager, name, version=None):
    argv = [NETBSD_INFO, "-e", "*"] if manager == "pkgin" else [OPENBSD_INFO, "-q"]
    names = query(argv)
    versions = package_versions(names, name)
    if manager == "pkg_add" and name == "openssl" and version is None and len(versions) > 1:
        return openssl_branch(versions)
    if manager == 'pkg_add' and len(versions) > 1 and version in versions:
        # OpenBSD permits nonconflicting package branches side by side. Accept
        # only the branch frozen by the profile or the applied dependency lock.
        return version
    return one_version(names, name, required=False)


def netbsd_available(sudo):
    global AVAILABLE
    if AVAILABLE is None:
        AVAILABLE = query([sudo, "-n", PKGIN, "avail"])
    return AVAILABLE


def candidate(manager, name, sudo):
    if manager == "pkgin":
        names = netbsd_available(sudo)
    elif name == "openssl":
        # A stable update for one branch can hide a newer branch in base.
        names = query([OPENBSD_INFO, "-a", "-Q", name])
    else:
        # pkg_info -Q stops at the first repository with any substring match.
        # An unrelated stable package (xwayland) can hide the base one (wayland).
        names = query([OPENBSD_INFO, "-Q", name])
        if not package_versions(names, name):
            names = query([OPENBSD_INFO, "-a", "-Q", name])
    available = package_versions(names, name)
    if manager == "pkg_add" and name == "openssl" and len(available) > 1:
        return openssl_branch(available)
    if manager == 'pkgin' and len(available) > 1:
        # pkgin applies its native version ordering and preferred.conf policy.
        # -n refuses installation and emits the selected plan one package per line.
        plan = query([sudo, '-n', PKGIN, '-n', '-p', 'install', name])
        selected = one_version(plan, name, required=True)
        if selected not in available:
            raise ValueError('pkgin selected a version outside the observed catalog for '+name)
        return selected
    return one_version(names, name, required=True)


def repository_state(manager, sudo):
    if manager == "pkgin":
        available = netbsd_available(sudo)
        # The native installer can create this configuration directory with
        # administrator-only access. Read it with native OS tools, without
        # changing the operator's permissions or elevating the worker Python.
        configuration = query([sudo, '-n', '/bin/cat', '/usr/pkg/etc/pkgin/repositories.conf'])
        response = query([sudo, '-n', '/bin/sh', '-c',
                          'if [ -e /usr/pkg/etc/pkgin/preferred.conf ]; then '
                          "printf 'present\\n'; /bin/cat /usr/pkg/etc/pkgin/preferred.conf; "
                          "else printf 'absent\\n'; fi"])
        presence, separator, preferred = response.partition('\n')
        if not separator or presence not in {'present', 'absent'} or (presence == 'absent' and preferred):
            raise ValueError('incomplete native pkgin preference observation')
        return {"available_sha256": hashlib.sha256(available.encode()).hexdigest(),
                "repositories": configuration, "configuration_sha256": hashlib.sha256(configuration.encode()).hexdigest(),
                "preferences": {'present': presence == 'present', 'content': preferred if presence == 'present' else None,
                                'sha256': hashlib.sha256(preferred.encode()).hexdigest() if presence == 'present' else None}}
    config = Path("/etc/installurl")
    return {"installurl": config.read_text(), "configuration_sha256": sha256_file(config),
            "release": os.uname().release}
