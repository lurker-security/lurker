"""A machine-wide persistent lock shared by setup and qualification workers."""

import json
import re

from lurker_build.common.transport.ssh import RemoteError


LOCK_SCRIPT = r'''
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
acl=
case "$(uname -s)" in
    Darwin) prefix=/opt; acl='! -acl' ;;
    *) prefix= ;;
esac
base=$prefix/srv/build/lurker/protected/lab
active=$base/active
action=$1
token=$2
case "$token" in ''|*[!a-f0-9]*) exit 64;; esac
# The first Env lock precedes Ansible. Never traverse an untrusted ancestor.
for path in "${prefix:-/}" "$prefix/srv" "$prefix/srv/build" "$prefix/srv/build/lurker" "$prefix/srv/build/lurker/protected" "$base"; do
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        case "$action" in
            inspect) printf 'null\n'; exit 0 ;;
            acquire) mkdir -m 755 "$path" || test -d "$path" ;;
            *) exit 73 ;;
        esac
    fi
    if [ -L "$path" ] || [ -z "$(find "$path" -prune -type d -user root ! -perm -0020 ! -perm -0002 $acl -print)" ]; then
        printf 'unsafe machine lock ancestor: %s\n' "$path" >&2
        exit 73
    fi
done
if [ -e "$active" ] || [ -L "$active" ]; then
    test ! -L "$active"
    test -n "$(find "$active" -prune -type d -user root -perm 0700 $acl -print)"
    for file in "$active/owner.json" "$active/token"; do
        test ! -L "$file"
        test -n "$(find "$file" -prune -type f -user root -links 1 -perm 0600 $acl -print)"
    done
fi
if [ "$action" = inspect ]; then
    if [ -d "$active" ]; then cat "$active/owner.json"; else printf 'null\n'; fi
    exit 0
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
        test -n "$(find "$marker" -prune -type d -user root ! -perm -0020 ! -perm -0002)"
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

    def owner(self):
        return {
            "schema": 1, "token": self.token, "operation": self.operation,
            "machine": self.identity.machine, "boot": self.identity.boot,
            "uid": self.identity.uid, "host_id": self.identity.host_id,
        }

    def acquire(self):
        owner = self.owner()
        observed = json.loads(self.command("acquire", owner).stdout)
        if observed != owner:
            raise RemoteError("retained lock has a different boot, identity, or operation")
        return observed

    def release(self):
        self.command("release")


def availability(transport, identity):
    """Inspect a host lock without acquiring it or exposing its token."""
    try:
        owner = HostLock(transport, identity, "0" * 32, "inspection").inspect()
    except (OSError, RuntimeError, ValueError) as error:
        return {"available": False, "problem": f"Cannot inspect the host lock. {error}"}
    if owner is None:
        return {"available": True, "problem": ""}
    operation = owner.get("operation", "unknown")
    return {"available": False, "operation": operation, "uid": owner.get("uid"),
            "problem": f"Host lock held by operation {operation} (user ID {owner.get('uid', 'unknown')}). "
                       "Resume or recover that operation before starting new work."}
