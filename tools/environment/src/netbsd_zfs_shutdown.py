"""Fixed NetBSD shutdown hook for the ZFS pool in one assigned test."""

import argparse
import platform
import subprocess


from lurker_lab.common.netbsd_zfs_shutdown import CHECK, HOOK, VERIFY


CONFIGURE = CHECK + r'''if [ "$1" = install ] && [ ! -e "$target" ] && [ ! -L "$target" ]; then
    stage=$(mktemp /etc/lurker-zfs-hook.XXXXXXXX)
    /usr/bin/install -o root -g wheel -m 0555 "$proposed" "$stage"
    ln "$stage" "$target"
    rm "$stage"
    stage=
fi
''' + VERIFY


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
