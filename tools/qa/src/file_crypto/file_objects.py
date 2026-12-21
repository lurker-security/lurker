"""Bounded, no-follow observations for private output-publication fixtures."""

import hashlib
import os
from pathlib import Path
import stat


LIMIT = 16 * 1024 * 1024


def identity(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
            'uid': info.st_uid, 'gid': info.st_gid, 'links': info.st_nlink,
            'bytes': info.st_size, 'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def same_protected_object(before, after, host=None):
    """Keep ctime in the evidence. Existing refusal and lease checks exclude it."""
    if before.get('valid') is not True or after.get('valid') is not True:
        return False
    if host not in (None, 'freebsd'):
        return before == after
    return {name: value for name, value in before.items() if name != 'ctime_ns'} == {
        name: value for name, value in after.items() if name != 'ctime_ns'}


def descriptor_snapshot(descriptor):
    """Read an already owned regular inode without changing its file offset."""
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
        raise ValueError('output fixture exceeds the regular-file observation bound')
    digest, offset = hashlib.sha256(), 0
    while offset < before.st_size:
        data = os.pread(descriptor, min(65536, before.st_size - offset), offset)
        if not data:
            raise ValueError('output fixture changed during observation')
        digest.update(data)
        offset += len(data)
    if identity(os.fstat(descriptor)) != identity(before):
        raise ValueError('output fixture changed during observation')
    return identity(before) | {'kind': 'regular', 'sha256': digest.hexdigest(), 'valid': True}


def object_snapshot(path):
    """Never open a link, FIFO or device, and never publish private entry names."""
    path, descriptor, info = Path(path), None, None
    try:
        info = path.lstat()
        result = identity(info) | {'valid': True}
        if stat.S_ISREG(info.st_mode):
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            result = descriptor_snapshot(descriptor)
            if identity(path.lstat()) != identity(info) or identity(os.fstat(descriptor)) != identity(info):
                raise ValueError('output fixture changed during observation')
        elif stat.S_ISLNK(info.st_mode):
            target = os.fsencode(os.readlink(path))
            result.update(kind='symlink', target_sha256=hashlib.sha256(target).hexdigest())
        elif stat.S_ISDIR(info.st_mode):
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if identity(os.fstat(descriptor)) != identity(info):
                raise ValueError('output directory changed during observation')
            entries = []
            with os.scandir(descriptor) as iterator:
                for entry in iterator:
                    if len(entries) >= 1024:
                        raise ValueError('output directory exceeds the entry observation bound')
                    entries.append(os.fsencode(entry.name))
            result.update(kind='directory', entries=len(entries),
                          entries_sha256=hashlib.sha256(b'\x00'.join(sorted(entries))).hexdigest())
        else:
            result['kind'] = 'fifo' if stat.S_ISFIFO(info.st_mode) else 'other'
        if identity(path.lstat()) != identity(info):
            raise ValueError('output fixture changed during observation')
        return result
    except FileNotFoundError:
        return {'valid': True, 'kind': 'absent'} if info is None else {'valid': False}
    except (OSError, ValueError):
        return {'valid': False}
    finally:
        if descriptor is not None:
            os.close(descriptor)


def publication_observation(path, original, descriptor, original_bytes):
    """Check atomic inode replacement and preservation of an open original inode."""
    current = object_snapshot(path)
    try:
        retained = descriptor_snapshot(descriptor)
        # Replacing an entry changes the old inode's link count and ctime.
        stable = ('device', 'inode', 'mode', 'uid', 'gid', 'bytes', 'mtime_ns', 'sha256', 'kind', 'valid')
        old_preserved = all(retained.get(name) == original.get(name) for name in stable)
        old_preserved = old_preserved and os.pread(descriptor, len(original_bytes) + 1, 0) == original_bytes
    except (OSError, ValueError):
        retained, old_preserved = {'valid': False}, False
    replaced = (current.get('valid') is True and current.get('kind') == 'regular'
                and current.get('links') == 1 and current.get('uid') == os.getuid()
                and stat.S_IMODE(current.get('mode', 0)) == 0o600
                and (current.get('device'), current.get('inode')) != (original.get('device'), original.get('inode')))
    return {'schema': 1, 'current': current, 'original_inode': retained,
            'distinct_private_inode': replaced, 'original_inode_preserved': old_preserved}
