"""Assemble fixed standard-library-only Gentoo inspection code."""

import inspect

from .gentoo_cache import check_distdir, create_distdir, portage_account
from .gentoo_database import EMPTY_FIELDS, IDENTITY_FIELDS, contents_records, inspect_database
from lurker_lab.common.formats.gentoo_metadata import DEPENDENCIES, REPOSITORY, inspect_metadata, repository_files
from .gentoo_native import (gentoo_repository, portage_command, reference_inventory, repository_configuration,
                            seal_repository, selected_packages)
from lurker_lab.common.formats.gentoo_package import DIRECTORIES, REPOSITORY_DIRECTORIES, DistfileReader, archive_inventory, inspect_gentoo, member_identity, payload_inventory
from lurker_lab.suites.linux.linux_guard import administrator_python
from lurker_lab.suites.linux.linux_program import BASE_SOURCE


FUNCTIONS = (repository_files, inspect_metadata, DistfileReader, member_identity, payload_inventory, archive_inventory, inspect_gentoo,
             contents_records, inspect_database, administrator_python, gentoo_repository, repository_configuration, portage_command,
             selected_packages, reference_inventory, seal_repository, portage_account, check_distdir, create_distdir)
AUDITOR_SOURCE = BASE_SOURCE
for name, value in (('DIRECTORIES', DIRECTORIES), ('REPOSITORY_DIRECTORIES', REPOSITORY_DIRECTORIES),
                    ('EMPTY_FIELDS', EMPTY_FIELDS), ('IDENTITY_FIELDS', IDENTITY_FIELDS)):
    AUDITOR_SOURCE += name + '=set(' + repr(sorted(value)) + ')\n'
AUDITOR_SOURCE += 'DEPENDENCIES=' + repr(DEPENDENCIES) + '\nREPOSITORY=' + repr(REPOSITORY) + '\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
