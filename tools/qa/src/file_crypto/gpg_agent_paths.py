"""Admit only the native socket namespace for one fresh GnuPG fixture home."""

import base64
import hashlib
import os
from pathlib import Path
import stat


def directory_identity(path):
    info = Path(path).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('GnuPG fixture directory is not private and login-owned')
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid, 'mode': stat.S_IMODE(info.st_mode)}


def native_socket_subdirectory(home):
    # Native Unix namespace, not a security digest. GnuPG homedir.c uses the first
    # 120 bits of SHA-1 and z-base-32 to name a non-default home's socket directory.
    # https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/common/homedir.c
    digest = hashlib.sha1(os.fsencode(home)).digest()[:15]
    standard = base64.b32encode(digest).decode('ascii').lower()
    return 'd.' + standard.translate(str.maketrans('abcdefghijklmnopqrstuvwxyz234567', 'ybndrfg8ejkmcpqxot1uwisza345h769'))


def admit_socket(home, path):
    home, path = Path(home), Path(path)
    if (not home.is_absolute() or home.resolve() != home or not path.is_absolute() or path.name != 'S.gpg-agent'
            or len(os.fsencode(path)) > 100):
        raise ValueError('invalid native GnuPG fixture socket path')
    home_id = directory_identity(home)
    if path.parent != home and path.parent.name != native_socket_subdirectory(home):
        raise ValueError('native socket is outside this fixture namespace')
    socket_directory = directory_identity(path.parent)
    if list(path.parent.iterdir()):
        raise ValueError('agent socket directory already contains state')
    return {'schema': 1, 'home': str(home), 'home_id': home_id, 'path': str(path),
            'directory': str(path.parent), 'directory_id': socket_directory, 'external': path.parent != home}


def verify_directories(record):
    try:
        return (directory_identity(record['home']) == record['home_id']
                and directory_identity(record['directory']) == record['directory_id'])
    except (OSError, ValueError):
        return False


def remove_empty_socket_directory(record):
    if not verify_directories(record):
        return False
    if not record['external']:
        return True
    try:
        os.rmdir(record['directory'])
        return not os.path.lexists(record['directory'])
    except OSError:
        return False
