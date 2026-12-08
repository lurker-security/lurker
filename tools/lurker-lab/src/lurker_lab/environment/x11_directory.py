"""Prepare the standard DragonFly X11 socket directory for login-user Xvfb."""

import os
from pathlib import Path
import platform
import stat

from lurker_lab.common.records import atomic_json
from .packages import command


DIRECTORY = Path('/tmp/.X11-unix')
EXPECTED = {'directory': True, 'uid': 0, 'gid': 0, 'mode': 0o1777}
CONFIGURE = '''
set -eu
test -d /tmp && test ! -L /tmp
if [ -e /tmp/.X11-unix ] || [ -L /tmp/.X11-unix ]; then
    test -d /tmp/.X11-unix && test ! -L /tmp/.X11-unix
fi
/usr/bin/install -d -o root -g wheel -m 1777 /tmp/.X11-unix
'''


def snapshot():
    try:
        info = os.lstat(DIRECTORY)
    except FileNotFoundError:
        return {'directory': False, 'uid': None, 'gid': None, 'mode': None}
    return {'directory': stat.S_ISDIR(info.st_mode), 'uid': info.st_uid,
            'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode)}


def prepare(identity, journal, *, apply):
    if identity.host_id != 'dragonflybsd' or platform.system() != 'DragonFly':
        raise ValueError('X11 socket directory setup requires the assigned DragonFly host')
    before = snapshot()
    changes = []
    if before != EXPECTED and apply:
        step = {'id': 'dragonfly-x11-directory', 'owner': 'root', 'before': before,
                'requested': EXPECTED, 'status': 'started'}
        path = Path(journal) / 'dragonfly-x11-directory.json'
        atomic_json(path, step)
        command([identity.sudo, '-n', '/bin/sh', '-c', CONFIGURE, 'lurker-lab-x11-directory'])
        observed = snapshot()
        if observed != EXPECTED:
            raise RuntimeError('DragonFly X11 socket directory does not have its standard root ownership and permissions')
        step.update(observed=observed, status='ready')
        atomic_json(path, step)
        changes.append(step)
    return changes, snapshot()
