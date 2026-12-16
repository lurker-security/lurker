"""Detach and reconcile an initial installer using only base POSIX utilities."""

import hashlib
from pathlib import PurePosixPath
import re
import shlex
import time

from lurker_lab.common.records import json_bytes
from lurker_lab.common.transport.ssh import RemoteCommandError, RemoteError


CONTROL = r'''
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/usr/pkg/bin
export PATH LC_ALL=C
action=$1
root=$2
claim=$3
private_parent() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        test ! -L "$1" && test -d "$1"
        return
    fi
    private_parent "$(dirname "$1")"
    mkdir -m 700 "$1"
}
if [ "$action" = launch ] && [ ! -e "$root" ] && [ ! -L "$root" ]; then
    parent=$(dirname "$root")
    private_parent "$parent"
    test -n "$(find "$parent" -prune -type d -user "$(id -u)" ! -perm -0077)"
    mkdir -m 700 "$root"
    printf '%s\n' "$claim" > "$root/claim"
    printf '%s\n' "$4" > "$root/run.sh"
    nohup /bin/sh "$root/run.sh" </dev/null >"$root/worker.log" 2>&1 &
    pid=$!
    printf '%s\n' "$pid" > "$root/launcher.pid"
    ps -p "$pid" -o lstart= > "$root/launcher.signature" || true
fi
if [ ! -e "$root" ] && [ ! -L "$root" ]; then printf 'status\tabsent\n'; exit 0; fi
test ! -L "$root" && test -d "$root"
test -n "$(find "$root" -prune -type d -user "$(id -u)" ! -perm -0077)"
if [ ! -f "$root/claim" ]; then printf 'status\tuncertain\n'; exit 0; fi
test "$(cat "$root/claim")" = "$claim" || { printf 'bootstrap claim differs\n' >&2; exit 73; }
terminal_if_present() {
    if [ -f "$root/terminal" ]; then
        printf 'status\tterminal\nexit\t%s\n' "$(cat "$root/terminal")"
        exit 0
    fi
}
terminal_if_present
for name in worker launcher; do
    if [ -f "$root/$name.pid" ] && [ -s "$root/$name.signature" ]; then
        pid=$(cat "$root/$name.pid")
        case "$pid" in ''|*[!0-9]*) exit 73;; esac
        original=$(cat "$root/$name.signature")
        current=$(ps -p "$pid" -o lstart= 2>/dev/null || true)
        if [ "$original" = "$current" ]; then printf 'status\trunning\n'; exit 0; fi
        terminal_if_present
        printf 'status\tstopped\n'; exit 0
    fi
done
terminal_if_present
printf 'status\tuncertain\n'
'''


def identity(token, script, arguments):
    if not re.fullmatch(r"[a-f0-9]{32}", token):
        raise ValueError("bootstrap job requires its machine lock token")
    return hashlib.sha256(json_bytes({"token": token, "script": script, "arguments": list(arguments)})).hexdigest()


def observe(transport, root, token, script, arguments=(), *, launch=False):
    path = PurePosixPath(root)
    if not path.is_absolute() or ".." in path.parts or "\n" in str(path) or str(path) == "/":
        raise ValueError("bootstrap job root must be an absolute private path")
    claim = identity(token, script, arguments)
    command = shlex.join(["/bin/sh", "-c", script, "lurker-bootstrap", *map(str, arguments)])
    wrapper = "\n".join(("#!/bin/sh", "umask 077", "root=" + shlex.quote(str(path)),
                         'export TMPDIR="$root"',
                         'printf "%s\\n" "$$" > "$root/worker.pid"',
                         'ps -p "$$" -o lstart= > "$root/worker.signature"',
                         command, "result=$?", 'printf "%s\\n" "$result" > "$root/.terminal"',
                         'mv "$root/.terminal" "$root/terminal"', 'exit "$result"', ""))
    result = transport.shell(CONTROL, ["launch" if launch else "observe", str(path), claim, wrapper])
    values = {}
    for line in result.stdout.decode().splitlines():
        name, separator, value = line.partition("\t")
        if not separator or name in values or name not in ("status", "exit"):
            raise RemoteError("malformed native bootstrap job observation")
        values[name] = value
    if values.get("status") not in ("absent", "running", "uncertain", "stopped", "terminal"):
        raise RemoteError("unknown native bootstrap job state")
    if values["status"] == "terminal":
        if not re.fullmatch(r"[0-9]{1,3}", values.get("exit", "")) or int(values["exit"]) > 255:
            raise RemoteError("invalid native bootstrap exit status")
        values["exit"] = int(values["exit"])
    return values | {"root": str(path), "request_sha256": claim}


def run(transport, root, token, script, arguments=(), *, timeout=3600):
    state = observe(transport, root, token, script, arguments, launch=True)
    deadline = time.monotonic() + timeout
    while state["status"] == "running" and time.monotonic() < deadline:
        print(f"{transport.host.id} bootstrap running", flush=True)
        time.sleep(2)
        state = observe(transport, root, token, script, arguments)
    if state["status"] != "terminal":
        raise RemoteError("bootstrap ownership requires reconciliation: " + state["status"] + "; " + str(root))
    if state["exit"]:
        raise RemoteCommandError("native bootstrap failed; retained log: " + str(PurePosixPath(root) / "worker.log"), state["exit"])
    return state
