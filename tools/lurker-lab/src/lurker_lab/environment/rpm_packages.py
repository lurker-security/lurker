"""Native RPM identities with separate DNF and Zypper repository queries."""

import os
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import sha256_file


RPM = "/usr/bin/rpm"
DNF = "/usr/bin/dnf"
ZYPPER = "/usr/bin/zypper"


def query(argv, check=True):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120, env=dict(os.environ, LC_ALL="C"))
    if check and result.returncode:
        diagnostic = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"native RPM query failed: {argv!r}\n{diagnostic[-4000:]}")
    return result


def installed(name):
    result = query([RPM, "-q", "--qf", "%{VERSION}-%{RELEASE}\n", name], check=False)
    if result.returncode:
        return None
    versions = set(result.stdout.splitlines())
    if len(versions) != 1:
        raise ValueError(f"multiple installed RPM versions for {name}")
    return versions.pop()


def dnf_candidate(name, sudo):
    result = query([sudo, "-n", DNF, "--cacheonly", "repoquery", "--latest-limit=1",
                    "--arch=x86_64,noarch", "--queryformat", "%{name}\t%{arch}\t%{version}-%{release}\n", name])
    rows = [line.split("\t") for line in result.stdout.splitlines()]
    if not rows or any(len(row) != 3 or row[0] != name or row[1] not in ("x86_64", "noarch") or not row[2] for row in rows):
        raise ValueError(f"missing or ambiguous DNF package identity for {name}")
    versions = {row[2] for row in rows}
    if len(versions) != 1:
        raise ValueError(f"missing or ambiguous DNF package candidate for {name}")
    return versions.pop()


def zypper_candidate(name):
    result = query([ZYPPER, "--non-interactive", "--no-refresh", "info", name])
    versions = set(re.findall(r"^Version\s*:\s*(\S+)$", result.stdout, re.MULTILINE))
    if len(versions) != 1:
        raise ValueError(f"missing or ambiguous Zypper package candidate for {name}")
    return versions.pop()


def repository_state(manager):
    directory = "/etc/yum.repos.d" if manager == "dnf" else "/etc/zypp/repos.d"
    argv = [DNF, "--cacheonly", "repolist", "--enabled"] if manager == "dnf" else [ZYPPER, "--non-interactive", "repos", "--details"]
    return {
        "repositories": query(argv).stdout,
        "sources": {str(path): sha256_file(path) for path in sorted(Path(directory).glob("*.repo"))},
        "installed": query([RPM, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"]).stdout,
    }
