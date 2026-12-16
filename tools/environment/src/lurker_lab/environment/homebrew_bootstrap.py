"""Install a missing native Homebrew with the pinned official installer."""

import base64
import subprocess
from pathlib import Path

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.transport.ssh import RemoteCommandError, RemoteError
from lurker_lab.common.transport import bootstrap_jobs


INSTALLER = {"commit": "1ab2a262b99a9ad41ad610719358647902ede66a",
             "url": "https://raw.githubusercontent.com/Homebrew/install/1ab2a262b99a9ad41ad610719358647902ede66a/install.sh",
             "sha256": "1a3e980f037257256f665a6dd3a67091d6f760e62459ea73c1bbd2e454c6530b", "bytes": 35663}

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

INSTALL = r'''
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
test "$(id -u)" -ne 0
test ! -e /opt/homebrew/bin/brew
test ! -L /opt/homebrew/bin/brew
test ! -d /opt/homebrew/Library/Homebrew
directory=$(mktemp -d "$TMPDIR/lurker-brew.XXXXXXXX")
installer=$directory/install.sh
trap 'rm -f "$installer"; rmdir "$directory"' EXIT
printf '%s' "$1" | /usr/bin/base64 -D > "$installer"
test "$(/usr/bin/shasum -a 256 "$installer" | /usr/bin/awk '{print $1}')" = "$2"
test "$(/usr/bin/wc -c < "$installer" | /usr/bin/tr -d ' ')" = "$3"
/usr/bin/env -i HOME="$HOME" USER="$(id -un)" LOGNAME="$(id -un)" PATH="$PATH" \
    TMPDIR="$TMPDIR" HOMEBREW_CACHE="$TMPDIR/brew-cache" NONINTERACTIVE=1 /bin/bash --noprofile --norc "$installer"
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


def prepare(transport, identity, *, root, token, journal):
    if identity.system != "Darwin" or identity.arch != "arm64":
        raise ValueError("Homebrew bootstrap requires the assigned native arm64 Mac")
    journal = Path(journal) if journal else None
    saved = read_json(journal) if journal and journal.exists() else None
    before = inspect(transport)
    if saved is None and before["state"] == "ready":
        return []
    if saved is None and before["state"] == "broken":
        raise RemoteCommandError("Repair the existing /opt/homebrew installation as its owner, then resume setup.", 69)
    if not root or not token or journal is None:
        raise ValueError("missing Homebrew requires a persistent job, lock token, and journal")
    owner = {"machine": identity.machine, "boot": identity.boot, "uid": identity.uid}
    if saved is not None and (saved["owner"] != owner or saved["installer"] != INSTALLER):
        raise ValueError("Homebrew bootstrap resume differs from its original owner or installer")
    if saved is not None and saved["status"] == "ready":
        if before["state"] != "ready":
            raise RemoteCommandError("Restore the completed Homebrew installation before resuming setup.", 69)
        return [{"id": "bootstrap.homebrew", "owner": identity.uid, "before": saved["before"], "after": before,
                 "installer": INSTALLER, "job": saved["job"]}]
    if saved is None:
        saved = {"schema": 1, "owner": owner, "before": before, "installer": INSTALLER, "status": "started"}
        atomic_json(journal, saved)
    archive = fetch_pinned(INSTALLER, journal.parent / "bootstrap-downloads")
    payload = base64.b64encode(archive.read_bytes()).decode("ascii")
    state = bootstrap_jobs.run(transport, root, token, INSTALL, [payload, INSTALLER["sha256"], str(INSTALLER["bytes"])])
    after = inspect(transport)
    if after["state"] != "ready":
        raise RemoteError("official Homebrew installer completed without a usable native prefix")
    saved.update(status="ready", after=after, job=state)
    atomic_json(journal, saved)
    return [{"id": "bootstrap.homebrew", "owner": identity.uid, "before": saved["before"], "after": after,
             "installer": INSTALLER, "job": state}]
