"""Read installed Gentoo atoms through Portage."""

import os
import subprocess


PORTAGEQ = "/usr/bin/portageq"


def query(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, env=dict(os.environ, LC_ALL="C"))
    if result.returncode:
        raise RuntimeError(f"Portage query failed: {argv!r}\n{(result.stderr or result.stdout)[-4000:]}")
    return result.stdout.strip()


def installed(name):
    return query([PORTAGEQ, "best_version", "/", name]) or None
