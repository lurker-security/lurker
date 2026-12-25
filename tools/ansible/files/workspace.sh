#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
root=$1
login=$(id -un "$SUDO_UID")
owner=${2:-"$login"}
block() { printf '%s\n' "$1" >&2; exit 73; }
[ "$owner" = "$login" ] || block "setup_owner must match SSH login $login"
[ "$root" != / ] && [ "$root" != "$3" ] || block "output_root must be a dedicated directory"

# Resolve parent links once. Create and inspect the workspace from that directory.
case "$root" in /*) ;; *) block "output_root must be absolute";; esac
case "$root" in
    /srv/build/lurker|/opt/srv/build/lurker|/srv/build/lurker/protected|/srv/build/lurker/protected/*|/opt/srv/build/lurker/protected|/opt/srv/build/lurker/protected/*)
        block "output_root must use the login-owned workspace outside the protected lab root";;
esac
parent=${root%/*}
leaf=${root##*/}
mkdir -p "${parent:-/}"
cd -P "${parent:-/}"
physical=$(pwd -P)
case "$root" in
    /srv/build/lurker/*|/opt/srv/build/lurker/*)
        # Protected helpers share these ancestors with the login workspace.
        acl=
        if [ "$(uname -s)" = Darwin ]; then acl='! -acl'; fi
        ancestor=$physical
        while :; do
            [ "$ancestor" = / ] && acl=
            [ -n "$(find "$ancestor" -prune -type d -user 0 ! -perm -0020 ! -perm -0002 $acl -print)" ] ||
                block "unsafe protected lab ancestor: $ancestor"
            [ "$ancestor" = / ] && break
            ancestor=${ancestor%/*}
            ancestor=${ancestor:-/}
        done;;
esac
[ ! -L "./$leaf" ] || block "linked output_root: $root"
case "$leaf" in ''|.|..) block "invalid output_root";; esac
mkdir -p -m 700 "./$leaf"
cd -P "./$leaf"
[ "$(pwd -P)" = "${physical%/}/$leaf" ] || block "unexpected output_root path"
[ ! . -ef "$3" ] || block "output_root must not be the login home"
if [ -z "$(find . -prune -user "$SUDO_UID" -print)" ]; then
    [ -n "$(find . -prune -user 0 -print)" ] || block "refusing to take over $root"
    contents=$(ls -A)
    [ -z "$contents" ] || block "refusing to take over nonempty $root"
fi
if [ -z "$(find . -prune -user "$SUDO_UID" -perm 0700 -print)" ]; then
    chown "$owner" .
    chmod 700 .
    echo changed
fi
