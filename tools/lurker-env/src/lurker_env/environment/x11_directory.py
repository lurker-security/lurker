"""Inspect the X11 socket directory prepared by Ansible."""

import os
from pathlib import Path
import stat


DIRECTORY = Path('/tmp/.X11-unix')
EXPECTED = {'directory': True, 'uid': 0, 'mode': 0o1777}


def snapshot():
    try:
        info = os.lstat(DIRECTORY)
    except FileNotFoundError:
        return {'directory': False, 'uid': None, 'mode': None}
    return {'directory': stat.S_ISDIR(info.st_mode), 'uid': info.st_uid,
            'mode': stat.S_IMODE(info.st_mode)}
