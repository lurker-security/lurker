"""Fixed NetBSD shutdown hook for the ZFS pool in one assigned test."""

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

active=/var/db/lurker/lab/active
request=$active/n06-zfs-export.request
receipt=$active/n06-zfs-export.receipt
[ -e "$request" ] || exit 0

trusted() {
    [ ! -L "$1" ] && [ "$(/usr/bin/find "$1" -prune -type "$2" -user root -group wheel ! -perm -0022 -print)" = "$1" ]
}

for path in /var /var/db /var/db/lurker/lab "$active" "$active/reboot-handoff"; do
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
link=/var/run/lurker-run/0/bsd/zfs-$pool/device
[ "$(/usr/bin/find /var/run/lurker-run -prune -type d -user root -perm 1777 -print)" = /var/run/lurker-run ]
for path in /var/run /var/run/lurker-run/0 /var/run/lurker-run/0/bsd "${link%/*}"; do
    trusted "$path" d
done
[ -L "$link" ] && [ "$(readlink "$link")" = "$device" ]
[ "$(/usr/bin/find "$link" -type l -user root -group wheel -links 1 -print)" = "$link" ]
status=$(/sbin/zpool status "$pool")
online=$(printf '%s\n' "$status" | awk '$2 == "ONLINE" && $3 ~ /^[0-9]+$/ { print $1 }')
[ "$online" = "$(printf '%s\n%s' "$pool" "$link")" ] || [ "$online" = "$(printf '%s\n%s' "$pool" "$device")" ]
/usr/bin/timeout 60 /sbin/zpool export "$pool"
active_pools=$(/sbin/zpool list -o name)
if printf '%s\n' "$active_pools" | awk '{print $1}' | grep -Fqx "$pool"; then exit 1; fi
set -C
printf '%s %s %s %s %s\n' "$token" "$boot" "$pool" "$guid" "$device" > "$receipt"
/bin/sync
'''


CHECK = r'''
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
test -d /tmp/lurker || mkdir -m 1777 /tmp/lurker
test "$(find /tmp/lurker -prune -type d -user root -perm 1777 -print)" = /tmp/lurker
proposed=$(mktemp /tmp/lurker/zfs-hook.XXXXXXXX)
stage=
trap 'rm -f "$proposed"; if [ -n "$stage" ]; then rm -f "$stage"; fi' EXIT
cat > "$proposed"
'''

VERIFY_FILES = r'''test ! -L "$target"
test "$(find "$target" -prune -type f -user root -group wheel -links 1 ! -perm -0022 -print)" = "$target"
test -x "$target"
cmp -s "$target" "$proposed"
scripts=$(for rcd in ${rc_directories:-/etc/rc.d}; do test ! -d "$rcd" || echo "$rcd"/*; done)
'''


# NetBSD reverses the selected output of rcorder for shutdown. The package
# startup script can warn about FILESYSTEMS even when it is not selected.
SHUTDOWN_ORDER = r'''status=0
order=$(rcorder -k shutdown ${rcshutdown_rcorder_flags:-} $scripts 2>&1) || status=$?
if [ "$status" -ne 0 ]; then
    warning=$(printf '%s\n' "$order" | grep -v '^/')
    printf '%s\n' "$warning" >&2
    test "$status" = 1
    test "$warning" = "rcorder: requirement \`FILESYSTEMS' in file \`/etc/rc.d/lurker_runtime' has no providers."
    if printf '%s\n' "$order" | grep -Fqx /etc/rc.d/lurker_runtime; then exit 1; fi
fi
printf '%s\n' "$order" | grep -Fx "$target"
'''


VERIFY = VERIFY_FILES + r"""order=$(rcorder -k shutdown ${rcshutdown_rcorder_flags:-} $scripts)
printf '%s\n' "$order" | grep -Fx "$target"
"""


def hook_command(sudo, action):
    if action != 'verify':
        raise ValueError('QA can only verify the installed NetBSD shutdown hook')
    return [sudo, '-n', '/bin/sh', '-c', CHECK + VERIFY_FILES + SHUTDOWN_ORDER, 'lurker-netbsd-zfs-hook', action]
