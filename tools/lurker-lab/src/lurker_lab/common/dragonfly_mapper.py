"""Inspect stock DragonFly mapper targets and provide the checked native loader."""

import os
from pathlib import Path
import stat
import subprocess


TARGETS = {'crypt', 'linear'}
EXPECTED = {'control': True, 'targets': sorted(TARGETS)}
LOAD = r'''
set -eu
for module in dm dm_target_crypt dm_target_linear; do
    path=/boot/kernel/$module.ko
    if /sbin/kldstat -m "$module" >/dev/null 2>&1; then continue; fi
    for directory in /boot /boot/kernel; do
        test ! -L "$directory"
        test -n "$(/usr/bin/find "$directory" -prune -type d -user root ! -perm -0020 ! -perm -0002)"
    done
    test ! -L "$path"
    test -n "$(/usr/bin/find "$path" -prune -type f -user root ! -perm -0020 ! -perm -0002)"
    /sbin/kldload "$path"
done
'''


def snapshot(identity):
    device = Path('/dev/mapper/control')
    try:
        control = stat.S_ISCHR(device.lstat().st_mode)
    except FileNotFoundError:
        control = False
    targets = set()
    if control:
        status = subprocess.run([identity.sudo, '-n', '--', '/sbin/dmsetup', 'targets'], capture_output=True, text=True,
                                env=dict(os.environ, LC_ALL="C"), timeout=30)
        if status.returncode == 0 and not status.stderr:
            targets = {row.split()[0] for row in status.stdout.splitlines() if row.strip()}
    return {'control': control, 'targets': sorted(TARGETS & targets)}
