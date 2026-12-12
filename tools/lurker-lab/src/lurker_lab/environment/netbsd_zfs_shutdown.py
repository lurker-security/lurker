"""Fixed NetBSD shutdown hook for the ZFS pool in one assigned test."""

import argparse
import platform
import subprocess


HOOK_PATH = '/etc/rc.d/lurker_qa_zfs'
REQUEST_NAME = 'n06-zfs-export.request'
RECEIPT_NAME = 'n06-zfs-export.receipt'

HOOK = r'''#!/bin/sh
# PROVIDE: lurker_qa_zfs
# REQUIRE: cgd zfs
# KEYWORD: shutdown nostart

[ "${1:-}" = stop ] || exit 0
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin LC_ALL=C
umask 077

active=/var/db/lurker-lab/active
request=$active/n06-zfs-export.request
receipt=$active/n06-zfs-export.receipt
[ -e "$request" ] || exit 0

trusted() {
    [ ! -L "$1" ] && [ "$(/usr/bin/find "$1" -prune -type "$2" -user root -group wheel ! -perm -0022 -print)" = "$1" ]
}

for path in /var /var/db /var/db/lurker-lab "$active" "$active/reboot-handoff"; do
    trusted "$path" d
done
for path in "$request" "$active/token" "$active/reboot-handoff/from"; do
    trusted "$path" f
    [ "$(/usr/bin/find "$path" -links 1 -print)" = "$path" ]
done
[ ! -e "$receipt" ] && [ ! -L "$receipt" ]
[ "$(wc -c < "$request")" -le 256 ]
IFS=' ' read -r token boot pool guid device extra < "$request"
[ -z "$extra" ]
printf '%s\n' "$token" | grep -Eq '^[a-f0-9]{32}$'
printf '%s\n' "$boot" | grep -Eq '^[1-9][0-9]{0,18}$'
printf '%s\n' "$pool" | grep -Eq '^lurker_[0-9]{1,10}-[0-9]{1,24}-[0-9]{1,20}$'
printf '%s\n' "$guid" | grep -Eq '^[1-9][0-9]{0,19}$'
printf '%s\n' "$device" | grep -Eq '^/dev/cgd(0|[1-9][0-9]{0,4})a$'
[ "$(cat "$active/token")" = "$token" ]
[ "$(cat "$active/reboot-handoff/from")" = "$boot" ]
[ "$(/sbin/sysctl -n kern.boottime)" = "$boot" ]

[ "$(/sbin/zpool list -H -p -o guid,health "$pool")" = "$(printf '%s\tONLINE' "$guid")" ]
link=/var/run/lurker-bsd/zfs-$pool/device
for path in /var/run /var/run/lurker-bsd "${link%/*}"; do
    trusted "$path" d
done
[ -L "$link" ] && [ "$(readlink "$link")" = "$device" ]
[ "$(/usr/bin/find "$link" -type l -user root -group wheel -links 1 -print)" = "$link" ]
status=$(/sbin/zpool status -P "$pool")
online=$(printf '%s\n' "$status" | awk '$2 == "ONLINE" && $3 ~ /^[0-9]+$/ { print $1 }')
[ "$online" = "$(printf '%s\n%s' "$pool" "$link")" ] || [ "$online" = "$(printf '%s\n%s' "$pool" "$device")" ]
/usr/bin/timeout 60 /sbin/zpool export "$pool"
active_pools=$(/sbin/zpool list -o name)
if printf '%s\n' "$active_pools" | awk '{print $1}' | grep -Fqx "$pool"; then exit 1; fi
set -C
printf '%s %s %s %s %s\n' "$token" "$boot" "$pool" "$guid" "$device" > "$receipt"
/bin/sync
'''


CONFIGURE = r'''
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin LC_ALL=C
umask 077
test "$(uname -s)" = NetBSD
test "$(id -u)" = 0
target=/etc/rc.d/lurker_qa_zfs
for path in /etc /etc/rc.d; do
    test ! -L "$path"
    test "$(find "$path" -prune -type d -user root -group wheel ! -perm -0022 -print)" = "$path"
done
set +u
. /etc/rc.subr
. /etc/rc.conf
set -u
checkyesno do_rcshutdown
proposed=$(mktemp /tmp/lurker-zfs-hook.XXXXXXXX)
stage=
trap 'rm -f "$proposed"; if [ -n "$stage" ]; then rm -f "$stage"; fi' EXIT
cat > "$proposed"
if [ "$1" = install ] && [ ! -e "$target" ] && [ ! -L "$target" ]; then
    stage=$(mktemp /etc/lurker-zfs-hook.XXXXXXXX)
    /usr/bin/install -o root -g wheel -m 0555 "$proposed" "$stage"
    ln "$stage" "$target"
    rm "$stage"
    stage=
fi
test ! -L "$target"
test "$(find "$target" -prune -type f -user root -group wheel -links 1 ! -perm -0022 -print)" = "$target"
test -x "$target"
cmp -s "$target" "$proposed"
scripts=$(for rcd in ${rc_directories:-/etc/rc.d}; do test ! -d "$rcd" || echo "$rcd"/*; done)
order=$(rcorder -k shutdown ${rcshutdown_rcorder_flags:-} $scripts)
printf '%s\n' "$order" | grep -Fx "$target"
'''


def hook_command(sudo, action):
    if action not in {'install', 'verify'}:
        raise ValueError('unknown NetBSD shutdown hook action')
    return [sudo, '-n', '/bin/sh', '-c', CONFIGURE, 'lurker-netbsd-zfs-hook', action]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('install', 'verify'))
    parser.add_argument('--sudo', default='/usr/pkg/bin/sudo')
    args = parser.parse_args()
    if platform.system() != 'NetBSD':
        parser.error('the shutdown hook requires its assigned NetBSD test host')
    return subprocess.run(hook_command(args.sudo, args.action), input=HOOK.encode('ascii'), timeout=30).returncode


if __name__ == '__main__':
    raise SystemExit(main())
