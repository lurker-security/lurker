"""Settle the existing native binfmt automount before a desktop storage baseline."""

import json
from pathlib import Path
import platform

from .linux_state import mount_inventory


_TARGET = '/proc/sys/fs/binfmt_misc'


def _mounts():
    return mount_inventory(Path('/proc/self/mountinfo').read_text())


def _status():
    return Path(_TARGET + '/status').read_text().strip()


def prepare_desktop_inventory():
    """Read a pre-existing automount; do not create or configure a service."""
    if platform.system() != 'Linux':
        raise ValueError('desktop inventory preparation requires native Linux')
    mounts = _mounts()
    existing = [row for row in mounts if row['mountpoint'] == _TARGET and row['filesystem'] == 'autofs']
    if not existing:
        return {'schema': 1, 'ready': True, 'binfmt_automount': False, 'binfmt_status': None}
    if len(existing) != 1 or existing[0]['source'] != 'systemd-1' or existing[0]['root'] != '/':
        raise ValueError('desktop binfmt automount is not the expected native service')
    status = _status()
    if status not in {'enabled', 'disabled'}:
        raise ValueError('desktop binfmt service status is unrecognized')
    active = [row for row in _mounts() if row['mountpoint'] == _TARGET and row['filesystem'] == 'binfmt_misc']
    if len(active) != 1 or active[0]['source'] != 'binfmt_misc' or active[0]['root'] != '/':
        raise ValueError('desktop binfmt automount did not become observable')
    return {'schema': 1, 'ready': True, 'binfmt_automount': True, 'binfmt_status': status}


def main():
    try:
        result = prepare_desktop_inventory()
    except (OSError, ValueError):
        print(json.dumps({'schema': 1, 'ready': False, 'reason': 'desktop-native-inventory-unavailable'}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
