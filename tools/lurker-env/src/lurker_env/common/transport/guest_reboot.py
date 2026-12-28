"""Verify a single assigned guest reboot and hand off its existing native lock."""

import json
import re
import shlex
import time

from .bootstrap_jobs import observe
from .ssh import IDENTITY_PROBE, RemoteError, identify, parse_identity


PREFLIGHT = r'''
set -eu
test "$(uname -s)" = "$1"
case "$1" in
Darwin) exit 64;;
Linux)
    test -d "/lib/modules/$2"
    if [ -d /run/systemd/system ] && [ -x /usr/bin/systemctl ]; then exit 0; fi
    test -x /sbin/shutdown
    ;;
FreeBSD|NetBSD|OpenBSD|DragonFly)
    # Some BSD installations restrict shutdown to a privileged group.
    # The assigned reboot runs as root through the existing sudo access.
    test -f /sbin/shutdown
    "$3" -n /bin/sh -c 'test -x /sbin/shutdown'
    ;;
*) exit 64;;
esac
'''

ROOT_REBOOT = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
test "$(uname -s)" != Darwin
for path in /srv /srv/build /srv/build/lurker /srv/build/lurker/protected /srv/build/lurker/protected/lab /srv/build/lurker/protected/lab/active; do
    test ! -L "$path"
    test -n "$(find "$path" -prune -type d -user root ! -perm -0020 ! -perm -0002)"
done
test "$(cat /srv/build/lurker/protected/lab/active/token)" = "$1"
test "$(cat /srv/build/lurker/protected/lab/active/owner.json)" = "$2"
case "$(uname -s)" in
Darwin) exit 64;;
Linux)
    if [ -d /run/systemd/system ] && [ -x /usr/bin/systemctl ]; then
        /usr/bin/systemctl reboot --no-block
    else
        /sbin/shutdown -r now
    fi
    ;;
FreeBSD|NetBSD|OpenBSD|DragonFly)
    /sbin/shutdown -r now
    ;;
*) exit 64;;
esac
'''

REBOOT = "\n".join(("set -eu", 'test "$(uname -s)" != Darwin',
                    'test "$(/bin/sh -c ' + shlex.quote(IDENTITY_PROBE) + ')" = "$2"', "sleep 2",
                    '"$1" -n /bin/sh -c ' + shlex.quote(ROOT_REBOOT) + ' guest-reboot "$3" "$4"', ""))

HANDOFF_MARKER = r'''
marker=/srv/build/lurker/protected/lab/active/reboot-handoff
trusted_marker() {
    test ! -L "$marker"
    test -n "$(find "$marker" -prune -type d -user root ! -perm -0020 ! -perm -0002)"
}
trusted_file() {
    test ! -L "$1"
    test -n "$(find "$1" -prune -type f -user root ! -perm -0020 ! -perm -0002 -links 1)"
}
'''

ISSUE_HANDOFF = HANDOFF_MARKER + r'''
test "$(uname -s)" = FreeBSD
test "$(uname -r)" = "$3"
export TZ=UTC
umask 077
boot="$(/sbin/sysctl -n kern.boottime)"
test "${boot%%\}*}" = "${4%%\}*}"
if [ "$4" = "$5" ]; then
    mkdir -m 700 "$marker"
    printf '%s\n' "$2" > "$marker/owner.json"
    printf '%s\n' "$3" > "$marker/release"
    printf '%s\n' "$boot" > "$marker/from"
else
    trusted_marker
    for path in "$marker/owner.json" "$marker/release" "$marker/boot"; do
        trusted_file "$path"
    done
    test "$(cat "$marker/owner.json")" = "$2"
    test "$(cat "$marker/release")" = "$3"
    test "$(cat "$marker/boot")" = "$boot"
    if [ -e "$marker/from" ] || [ -L "$marker/from" ]; then
        trusted_file "$marker/from"
    fi
    mv -f "$marker/boot" "$marker/from"
fi
'''
ROOT_HANDOFF_REBOOT = ROOT_REBOOT.replace('case "$(uname -s)" in', ISSUE_HANDOFF + 'case "$(uname -s)" in', 1)
HANDOFF_REBOOT = (REBOOT.replace(shlex.quote(ROOT_REBOOT), shlex.quote(ROOT_HANDOFF_REBOOT))
                  .replace('guest-reboot "$3" "$4"', 'guest-reboot "$3" "$4" "$5" "$6" "$7"'))

CONFIRM_HANDOFF = r'''
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C TZ=UTC
active=/srv/build/lurker/protected/lab/active
''' + HANDOFF_MARKER + r'''
for path in /srv /srv/build /srv/build/lurker /srv/build/lurker/protected /srv/build/lurker/protected/lab "$active"; do
    test ! -L "$path"
    test -n "$(find "$path" -prune -type d -user root ! -perm -0020 ! -perm -0002)"
done
trusted_marker
for path in "$active/token" "$active/owner.json" "$marker/owner.json" "$marker/release"; do
    trusted_file "$path"
done
test "$(cat "$active/token")" = "$1"
test "$(cat "$active/owner.json")" = "$2"
test "$(cat "$marker/owner.json")" = "$2"
test "$(uname -s)" = FreeBSD
test "$(uname -r)" = "$(cat "$marker/release")"
boot="$(/sbin/sysctl -n kern.boottime)"
test "${boot%%\}*}" = "${3%%\}*}"
test "${boot%%\}*}" != "${4%%\}*}"
if [ -e "$marker/from" ] || [ -L "$marker/from" ]; then
    trusted_file "$marker/from"
    previous="$(cat "$marker/from")"
    test "${previous%%\}*}" = "${4%%\}*}"
else
    # Older rounds did not record the first handoff's starting boot separately.
    test "$4" = "$5"
fi
target=$marker/boot
if [ -e "$target" ] || [ -L "$target" ]; then
    trusted_file "$target"
    test "$(cat "$target")" = "$boot"
else
    ( set -C; printf '%s\n' "$boot" > "$target" )
fi
'''


# Native request scripts are part of the persistent launch claim. Keep the
# established FreeBSD script so a newer collector can observe the same request.
LINUX_ROOT_HANDOFF_REBOOT = (ROOT_HANDOFF_REBOOT.replace('test "$(uname -s)" = FreeBSD', 'test "$(uname -s)" = Linux')
                             .replace('/sbin/sysctl -n kern.boottime', 'cat /proc/sys/kernel/random/boot_id'))
LINUX_HANDOFF_REBOOT = HANDOFF_REBOOT.replace(shlex.quote(ROOT_HANDOFF_REBOOT), shlex.quote(LINUX_ROOT_HANDOFF_REBOOT))
LINUX_CONFIRM_HANDOFF = (CONFIRM_HANDOFF.replace('test "$(uname -s)" = FreeBSD', 'test "$(uname -s)" = Linux')
                         .replace('/sbin/sysctl -n kern.boottime', 'cat /proc/sys/kernel/random/boot_id')
                         .replace('    # Older rounds did not record the first handoff\'s starting boot separately.\n'
                                  '    test "$4" = "$5"', '    exit 64'))


def bsd_handoff_scripts(system):
    system_check = f'test "$(uname -s)" = {system}'
    root = ROOT_HANDOFF_REBOOT.replace('test "$(uname -s)" = FreeBSD', system_check)
    request = HANDOFF_REBOOT.replace(shlex.quote(ROOT_HANDOFF_REBOOT), shlex.quote(root))
    confirm = CONFIRM_HANDOFF.replace('test "$(uname -s)" = FreeBSD', system_check)
    confirm = confirm.replace('    # Older rounds did not record the first handoff\'s starting boot separately.\n'
                              '    test "$4" = "$5"', '    exit 64')
    return request, confirm


HANDOFF_SCRIPTS = {
    "FreeBSD": (HANDOFF_REBOOT, CONFIRM_HANDOFF),
    "Linux": (LINUX_HANDOFF_REBOOT, LINUX_CONFIRM_HANDOFF),
    **{system: bsd_handoff_scripts(system) for system in ("NetBSD", "OpenBSD", "DragonFly")},
}


def capture(transport, host, identity):
    raw = transport.shell(IDENTITY_PROBE).stdout
    if parse_identity(host, raw) != identity:
        raise ValueError("guest identity changed before its reboot intent was saved")
    return raw.decode().rstrip("\n")


def same_machine(before, after):
    fields = ("host_id", "system", "arch", "distribution", "distribution_release", "uid", "home", "machine", "sudo")
    return all(getattr(before, name) == getattr(after, name) for name in fields)


def owner_record(identity, token, operation):
    return {"schema": 1, "token": token, "operation": operation, "machine": identity.machine,
            "boot": identity.boot, "uid": identity.uid, "host_id": identity.host_id}


def require_reboot_assignment(host):
    if host.profile_id == "macos" or host.allow_reboot is not True:
        raise ValueError("guest reboot requires an assigned disposable guest; macOS is excluded")


def validate_target(host, expected_release, resume):
    require_reboot_assignment(host)
    if resume and not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}", resume):
        raise ValueError("invalid guest reboot operation ID")
    if (not resume or expected_release is not None) and (
            not isinstance(expected_release, str) or not re.fullmatch(r"[0-9][a-zA-Z0-9_.+-]*", expected_release)):
        raise ValueError("guest reboot requires the exact expected native kernel release")


def launch_locked_reboot(transport, host, before, lock, owner, native_probe, job, *, launch=True, handoff=False):
    """Request ordinary shutdown or observe its original native job under the existing lock."""
    require_reboot_assignment(host)
    expected = owner_record(before, owner["token"], owner["operation"])
    if handoff:
        expected["boot"] = owner["boot"]
    if before.host_id != host.profile_id or before.system == "Darwin" or owner != expected or lock.inspect() != owner:
        raise ValueError("the assigned guest no longer holds the original operation lock")
    arguments = [before.sudo, native_probe, owner["token"], json.dumps(owner, sort_keys=True)]
    script = REBOOT
    if handoff:
        if before.system not in HANDOFF_SCRIPTS:
            raise ValueError("this reboot handoff requires an assigned native Linux or BSD guest")
        arguments.extend((before.release, before.boot, owner["boot"]))
        script = HANDOFF_SCRIPTS[before.system][0]
    return observe(transport, job, owner["token"], script,
                   arguments, launch=launch)


def confirm_locked_handoff(transport, host, before, lock, owner, after):
    require_reboot_assignment(host)
    if (before.system not in HANDOFF_SCRIPTS or not same_machine(before, after) or before.host_id != host.profile_id
            or before.boot == after.boot or before.release != after.release
            or owner != owner_record(before, owner["token"], owner["operation"]) | {"boot": owner["boot"]}
            or lock.inspect() != owner):
        raise ValueError("cannot confirm the original guest lock on this boot")
    script = HANDOFF_SCRIPTS[before.system][1]
    transport.run([before.sudo, "-n", "/bin/sh", "-c", script, "guest-reboot-handoff",
                   owner["token"], json.dumps(owner, sort_keys=True), after.boot, before.boot, owner["boot"]])


def observe_new_boot(transport, before, expected_release, lock, expected_owner, *, timeout):
    """Verify the new boot and leave the original lock for the caller to release."""
    deadline = time.monotonic() + timeout
    observation = {"status": "blocked"}
    while True:
        try:
            current = identify(transport)
            if not same_machine(before, current):
                return observation | {"reason": "guest identity changed after the reboot request"}
            if current.boot != before.boot:
                if current.release != expected_release:
                    return observation | {"reason": "the guest booted an unexpected kernel; retain the original lock",
                                          "after": current.record()}
                if lock.inspect() != expected_owner:
                    return observation | {"reason": "the reboot lock owner changed before completion",
                                          "after": current.record()}
                return observation | {"status": "verified", "after": current.record(),
                                      "reason": "the expected guest kernel and new boot identity are verified"}
        except RemoteError as error:
            observation["last_observation_error"] = str(error)
        if time.monotonic() >= deadline:
            return observation | {"reason": "resume the original reboot operation; a new boot is not yet verified"}
        print(before.host_id + " waiting for its assigned guest reboot", flush=True)
        time.sleep(5)
