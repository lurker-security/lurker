"""Fixed pkgsrc configuration and removal of inode-bound private directories."""

from pathlib import Path

from .netbsd_guard import root_path
from lurker_lab.suites.bsd.bsd_directories import retire_private_directories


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
    if not isinstance(directories, dict) or len(directories) > 250000:
        raise ValueError('NetBSD owned private directory inventory is invalid or oversized')
    database = root_path(database, True)
    registered = query(['/usr/sbin/pkg_info', '-K', str(database), '-e', 'lurker-[0-9]*'])
    if registered != {'exit': 1, 'stdout': '', 'stderr': ''} or list(database.glob('lurker-*')):
        raise ValueError('NetBSD registration must be absent before retiring owned empty directories')
    return retire_private_directories(directories, 'usr/pkg', root_path)
