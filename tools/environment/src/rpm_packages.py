"""Read installed RPM versions on Fedora and openSUSE."""

import os
import subprocess


RPM = "/usr/bin/rpm"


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
