"""A private mount parent for login FUSE policies. Never put case data here."""

import hashlib
import os
from pathlib import Path
import pwd

from lurker_lab.common.records import bounded_regular_file, load_json
from lurker_lab.common.source import private_directory


def home_parent(work, home):
    name = hashlib.sha256(os.fsencode(work)).hexdigest()[:24]
    return Path(home) / '.lurker-test' / name


def parent_identity(parent):
    uid = os.getuid()
    if not uid or uid != os.geteuid() or parent.resolve(strict=True) != parent:
        raise ValueError('FUSE requires the original login directory')
    for path in (parent.parent, parent):
        info = path.lstat()
        if info.st_mode != 0o40700 or info.st_uid != uid:
            raise ValueError('FUSE requires a private login-owned mount parent')
    return dict(uid=uid, inode=info.st_ino, fsid=os.statvfs(parent).f_fsid)


def grant_parent(work):
    if not os.getuid() or os.getuid() != os.geteuid():
        raise ValueError('Only the login user can create a FUSE mount parent')
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if home == Path('/') or home.resolve(strict=True) != home:
        raise ValueError('FUSE requires a canonical login home')
    parent = home_parent(work, home)
    private_directory(parent.parent)
    parent.mkdir(mode=0o700)
    return parent_identity(parent)


def assigned_parent(work, record):
    if 'home_mount' not in record:
        return work / 'payload'
    parent = home_parent(work, pwd.getpwuid(os.getuid()).pw_dir)
    if parent_identity(parent) != record['home_mount']:
        raise ValueError('The FUSE mount parent changed')
    return parent


def payload_parent(work):
    try:
        data = bounded_regular_file(work / 'resources.json', 65536)
    except FileNotFoundError:
        return work / 'payload'
    return assigned_parent(work, load_json(data))


def release_parent(work, record):
    """Remove only empty mount directories. Never descend into a mount."""
    if 'home_mount' not in record:
        return
    parent = assigned_parent(work, record)
    if parent.is_mount():
        raise ValueError('The FUSE mount parent is still mounted')
    children = list(parent.iterdir())
    for leaf in children:
        info = leaf.lstat()
        if (leaf.name not in {'mount', 'duplicate-mount', 'mounted vault', 'unprivileged'}
                or info.st_mode != 0o40700 or info.st_uid != os.getuid() or leaf.is_mount()):
            raise ValueError('The FUSE mount directory is in use or changed')
    for leaf in children:
        leaf.rmdir()
    parent.rmdir()
