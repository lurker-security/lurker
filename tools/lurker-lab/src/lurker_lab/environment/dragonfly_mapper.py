"""Enable the stock DragonFly device mapper on the current boot."""

from pathlib import Path
import stat

from lurker_lab.common.records import atomic_json
from .packages import command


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
        status = command([identity.sudo, '-n', '--', '/sbin/dmsetup', 'targets'], check=False, timeout=30)
        if status.returncode == 0 and not status.stderr:
            targets = {row.split()[0] for row in status.stdout.splitlines() if row.strip()}
    return {'control': control, 'targets': sorted(TARGETS & targets)}


def prepare(identity, journal, *, apply):
    before = snapshot(identity)
    if not apply or before == EXPECTED:
        return [], before
    path = Path(journal) / 'dragonfly-device-mapper.json'
    step = {'id': 'dragonfly-device-mapper', 'owner': 'root', 'before': before,
            'requested': EXPECTED, 'status': 'started'}
    atomic_json(path, step)
    result = command([identity.sudo, '-n', '--', '/bin/sh', '-c', LOAD, 'lurker-lab-dragonfly-mapper'],
                     check=False, timeout=60)
    observed = snapshot(identity)
    step.update(status='ready' if observed == EXPECTED else 'blocked', observed=observed,
                exit=result.returncode, diagnostic=result.stderr[-2000:])
    atomic_json(path, step)
    return ([step] if observed != before else []), observed
