"""Admit and seed only the fixed public E11 PDF, never a host path or a secret."""

import base64
import binascii
import hashlib
import os
import stat

from lurker_lab.suites.planning.catalog import BITCOIN
from .isolation_files import owned_directory


def public_input_packet(data):
    if (type(data) is not bytes or len(data) != BITCOIN['bytes']
            or hashlib.sha256(data).hexdigest() != BITCOIN['sha256']):
        raise ValueError('isolated public input differs from the pinned PDF')
    return {'schema': 1, 'name': 'bitcoin.pdf', 'encoding': 'base64',
            'data': base64.b64encode(data).decode('ascii')}


def public_input_bytes(packet):
    if (not isinstance(packet, dict) or set(packet) != {'schema', 'name', 'encoding', 'data'}
            or type(packet['schema']) is not int or packet['schema'] != 1
            or packet['name'] != 'bitcoin.pdf' or packet['encoding'] != 'base64'
            or type(packet['data']) is not str
            or len(packet['data']) != 4 * ((BITCOIN['bytes'] + 2) // 3)):
        raise ValueError('isolated public input has an invalid packet or byte bound')
    try:
        data = base64.b64decode(packet['data'].encode('ascii'), validate=True)
    except (UnicodeError, binascii.Error) as error:
        raise ValueError('isolated public input is not canonical base64') from error
    if public_input_packet(data) != packet:
        raise ValueError('isolated public input is not canonical base64')
    return data


def seed_public_input(root_descriptor, packet, uid, gid):
    """Use fixed descriptor-relative names under an inaccessible unstarted root."""
    data = public_input_bytes(packet)
    if type(uid) is not int or uid <= 0 or type(gid) is not int or gid < 0:
        raise ValueError('isolated public input requires a non-root login owner')
    root = owned_directory(root_descriptor)
    current, output = os.dup(root_descriptor), None
    try:
        for name in ('work', 'payload'):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
            try:
                info = os.fstat(child)
                if (info.st_dev != root.st_dev or info.st_uid != uid or info.st_gid != gid
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    raise ValueError('isolated public input directory differs from its private login owner')
            except BaseException:
                os.close(child)
                raise
            os.close(current)
            current = child
        if os.listdir(current):
            raise ValueError('isolated public input requires an empty payload directory')
        output = os.open('input.pdf', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=current)
        pending = memoryview(data)
        while pending:
            written = os.write(output, pending)
            if written <= 0:
                raise ValueError('isolated public input copy did not advance')
            pending = pending[written:]
        os.fchown(output, uid, gid)
        os.fchmod(output, 0o600)
        os.fsync(output)
        info = os.fstat(output)
        digest = hashlib.sha256(os.pread(output, len(data) + 1, 0)).hexdigest()
        named = os.stat('input.pdf', dir_fd=current, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_dev != root.st_dev or info.st_nlink != 1
                or info.st_uid != uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size != len(data) or digest != BITCOIN['sha256']
                or (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino)):
            raise ValueError('isolated public input copy differs from its fixed bytes or identity')
        os.fsync(current)
        return {'path': '/work/payload/input.pdf', 'bytes': len(data), 'sha256': digest,
                'device': info.st_dev, 'inode': info.st_ino, 'uid': uid, 'gid': gid, 'mode': 0o600}
    finally:
        if output is not None:
            os.close(output)
        os.close(current)
