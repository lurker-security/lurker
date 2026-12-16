"""Assemble fixed Arch inspection and transaction configuration code."""

import inspect

from .arch_database import database_sections, inspect_database
from lurker_lab.common.formats.arch_metadata import BUILD_FIELDS, DEPENDENCIES, PKG_FIELDS, inspect_metadata, parse_metadata
from lurker_lab.common.formats.arch_mtree import inspect_mtree, mtree_word
from lurker_lab.common.formats.arch_package import CONTROLS, DIRECTORIES, ZSTD, archive_inventory, inspect_arch
from lurker_lab.suites.linux.linux_program import BASE_SOURCE


PACMAN = '/usr/bin/pacman'
PACMAN_DB = '/var/lib/pacman'


def configuration_text(root, architecture):
    if architecture not in {'x86_64', 'aarch64'}:
        raise ValueError('native Arch configuration requires the admitted architecture')
    return ('[options]\nRootDir = /\nDBPath = /var/lib/pacman/\nLogFile = ' + str(root/'pacman.log')
            + '\nArchitecture = ' + architecture + '\nSigLevel = Required DatabaseOptional\n'
              'LocalFileSigLevel = Never\nRemoteFileSigLevel = Required\nCheckSpace\n')


def write_configuration(root, architecture):
    import os
    path = root/'pacman.conf'
    expected = configuration_text(root, architecture).encode('utf-8')
    root_path(root, True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(expected)
        output.flush()
        os.fsync(output.fileno())
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return root_path(path)


FUNCTIONS = (parse_metadata, inspect_metadata, mtree_word, inspect_mtree, archive_inventory, inspect_arch, database_sections, inspect_database,
             configuration_text, write_configuration)
AUDITOR_SOURCE = BASE_SOURCE + '\nimport gzip,io\n'
for name, value in (('PKG_FIELDS', PKG_FIELDS), ('BUILD_FIELDS', BUILD_FIELDS), ('DEPENDENCIES', DEPENDENCIES),
                    ('CONTROLS', CONTROLS), ('DIRECTORIES', DIRECTORIES)):
    AUDITOR_SOURCE += name + '=set(' + repr(sorted(value)) + ')\n'
for name, value in (('PACMAN', PACMAN), ('PACMAN_DB', PACMAN_DB), ('ZSTD', ZSTD)):
    AUDITOR_SOURCE += name + '=' + repr(value) + '\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
