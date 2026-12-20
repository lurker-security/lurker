"""Inspect native Homebrew without triggering a download or update."""

import subprocess

from lurker_lab.common.transport.ssh import RemoteError


PROBE = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1
brew=/opt/homebrew/bin/brew
state=absent
version=
if [ -e "$brew" ] || [ -L "$brew" ] || [ -d /opt/homebrew/Library/Homebrew ]; then
    state=broken
    if [ -x "$brew" ] && [ "$("$brew" --prefix 2>/dev/null)" = /opt/homebrew ] &&
       output=$("$brew" --version 2>/dev/null) && [ -n "$output" ]; then
        version=$(printf '%s\n' "$output" | /usr/bin/head -n 1)
        state=ready
    fi
fi
printf '%s\t%s\n' "$state" "$version"
'''


def inspect(transport=None):
    if transport is None:
        result = subprocess.run(["/bin/sh", "-c", PROBE], capture_output=True, timeout=60, check=True)
    else:
        result = transport.shell(PROBE)
    state, separator, version = result.stdout.decode().rstrip("\n").partition("\t")
    if (not separator or state not in ("absent", "ready", "broken")
            or (state == "ready") != bool(version) or any(c in version for c in "\n\t\r")):
        raise RemoteError("malformed native Homebrew observation")
    return {"path": "/opt/homebrew/bin/brew", "state": state, "version": version}
