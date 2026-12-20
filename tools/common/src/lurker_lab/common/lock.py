"""A machine-wide persistent lock shared by setup and qualification workers."""

import json
import re

from lurker_lab.common.transport.ssh import RemoteError


LOCK_SCRIPT = r'''
set -eu
umask 077
base=/var/db/lurker/lab
active=$base/active
action=$1
token=$2
case "$token" in ''|*[!a-f0-9]*) exit 64;; esac
if [ -e "$base" ] && { [ -L "$base" ] || [ -z "$(find "$base" -prune -type d -user root ! -perm -0022)" ]; }; then
    printf 'unsafe machine lock directory\n' >&2
    exit 73
fi
if [ "$action" = inspect ]; then
    if [ -d "$active" ]; then cat "$active/owner.json"; else printf 'null\n'; fi
    exit 0
fi
if [ ! -d /var/db ]; then mkdir -m 755 /var/db; fi
if [ -L /var/db ] || [ -z "$(find /var/db -prune -type d -user root ! -perm -0022)" ]; then
    printf 'unsafe machine lock parent\n' >&2
    exit 73
fi
if [ ! -d /var/db/lurker ]; then mkdir -m 755 /var/db/lurker; fi
if [ -L /var/db/lurker ] || [ -z "$(find /var/db/lurker -prune -type d -user root ! -perm -0022)" ]; then
    printf 'unsafe Lurker database parent\n' >&2
    exit 73
fi
if [ ! -d "$base" ]; then mkdir -m 755 "$base"; fi
if [ -L "$base" ] || [ -z "$(find "$base" -prune -type d -user root ! -perm -0022)" ]; then
    printf 'unsafe machine lock directory\n' >&2
    exit 73
fi
case "$action" in
acquire)
    if mkdir -m 700 "$active" 2>/dev/null; then
        printf '%s\n' "$token" > "$active/token"
        printf '%s\n' "$3" > "$active/owner.json"
    else
        if [ ! -f "$active/token" ] || [ "$(cat "$active/token")" != "$token" ]; then
            printf 'machine lock belongs to another operation\n' >&2
            exit 73
        fi
    fi
    cat "$active/owner.json"
    ;;
release)
    test -d "$active"
    test "$(cat "$active/token")" = "$token"
    marker=$active/reboot-handoff
    if [ -e "$marker" ] || [ -L "$marker" ]; then
        test ! -L "$marker"
        test -n "$(find "$marker" -prune -type d -user root ! -perm -0022)"
        rm -f "$marker/owner.json" "$marker/release" "$marker/boot" "$marker/from"
        rmdir "$marker"
    fi
    rm "$active/owner.json" "$active/token"
    rmdir "$active"
    ;;
*) exit 64;;
esac
'''


class HostLock:
    def __init__(self, transport, identity, token, operation):
        if not re.fullmatch(r"[a-f0-9]{32}", token):
            raise ValueError("lock token must be 32 hexadecimal characters")
        self.transport = transport
        self.identity = identity
        self.token = token
        self.operation = operation

    def command(self, action, metadata=None):
        args = [self.identity.sudo, "-n", "/bin/sh", "-c", LOCK_SCRIPT, "lurker-lab-lock", action, self.token]
        if metadata is not None:
            args.append(json.dumps(metadata, sort_keys=True))
        return self.transport.run(args)

    def inspect(self):
        return json.loads(self.command("inspect").stdout)

    def acquire(self):
        owner = {
            "schema": 1, "token": self.token, "operation": self.operation,
            "machine": self.identity.machine, "boot": self.identity.boot,
            "uid": self.identity.uid, "host_id": self.identity.host_id,
        }
        observed = json.loads(self.command("acquire", owner).stdout)
        if observed != owner:
            raise RemoteError("retained lock has a different boot, identity, or operation")
        return observed

    def release(self):
        self.command("release")
