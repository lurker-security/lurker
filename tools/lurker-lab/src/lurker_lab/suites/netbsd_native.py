"""Fixed pkgsrc configuration and removal of inode-bound private directories."""

from pathlib import Path

from .netbsd_guard import root_path
from .schema import fields


def configuration_text(native):
    database = root_path(native['database'], True)
    refcount = root_path(native['refcount_database'], True)
    if any(any(char.isspace() for char in str(value)) for value in (database, refcount)):
        raise ValueError('NetBSD package database path cannot be encoded in the fixed configuration')
    # This file applies only to the independently audited local candidate.
    # No repository, dependency download or global policy change is enabled.
    return ('PKG_DBDIR=' + str(database) + '\nPKG_REFCOUNT_DBDIR=' + str(refcount)
            + '\nPKG_PATH=\nCHECK_LICENSE=always\nACCEPTABLE_LICENSES=gnu-gpl-v3\nCHECK_OS_VERSION=yes\nVERIFIED_INSTALLATION=never\n')


def retire_directories(directories, database, query):
    import os
    import stat
    if not isinstance(directories, dict) or len(directories) > 250000:
        raise ValueError('NetBSD owned private directory inventory is invalid or oversized')
    database = root_path(database, True)
    registered = query(['/usr/sbin/pkg_info', '-K', str(database), '-e', 'lurker-[0-9]*'])
    if registered != {'exit': 1, 'stdout': '', 'stderr': ''} or list(database.glob('lurker-*')):
        raise ValueError('NetBSD registration must be absent before retiring owned empty directories')
    # Validate the complete scope before changing the first directory.
    for value, record in directories.items():
        path = Path(value)
        if (str(path) != value or '..' in path.parts
                or not (value in {'usr/pkg/libexec/lurker', 'usr/pkg/share/lurker'}
                        or value.startswith(('usr/pkg/libexec/lurker/', 'usr/pkg/share/lurker/')))):
            raise ValueError('NetBSD directory retirement leaves its owned private roots')
        fields(record, 'device inode mode')
        if (type(record['device']) is not int or record['device'] < 0 or type(record['inode']) is not int or record['inode'] <= 0
                or type(record['mode']) is not int or record['mode'] != 0o755):
            raise ValueError('NetBSD private directory lacks its recorded native identity')
    removed, absent = [], []
    for value in sorted(directories, key=lambda name: (name.count('/'), name), reverse=True):
        path, expected = Path('/'+value), directories[value]
        if not os.path.lexists(path):
            absent.append(value)
            continue
        info = root_path(path, True).stat()
        if {'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode)} != expected:
            raise ValueError('NetBSD private directory identity changed before retirement')
        # rmdir never removes files, unknown content, links or a populated tree.
        path.rmdir()
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        removed.append(value)
    return {'schema': 1, 'removed': removed, 'already_absent': absent}
