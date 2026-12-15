"""Assemble fixed RPM inspection code for the administrator's OS Python."""

import inspect

from lurker_lab.common.formats.cpio import inspect_newc
from lurker_lab.suites.linux.linux_program import BASE_SOURCE
from lurker_lab.common.formats.rpm_headers import (DEPENDENCIES, FILE_TAGS, HEADER_QUERY, HOOKS, IDENTITY, REQUIRES_QUERY, RPMLIB,
                          dependency_inventory, header_inventory, scalar)
from lurker_lab.common.formats.rpm_package import RPM, RPM_DB, RPM2CPIO, RPM_MACROS, RPM_RC, inspect_rpm


FUNCTIONS = (inspect_newc, scalar, header_inventory, dependency_inventory, inspect_rpm)
AUDITOR_SOURCE = BASE_SOURCE + '\n'
for name, value in (('IDENTITY', IDENTITY), ('HOOKS', HOOKS), ('FILE_TAGS', FILE_TAGS), ('HEADER_QUERY', HEADER_QUERY),
                    ('REQUIRES_QUERY', REQUIRES_QUERY), ('RPMLIB', RPMLIB), ('RPM', RPM), ('RPM2CPIO', RPM2CPIO),
                    ('RPM_MACROS', RPM_MACROS), ('RPM_RC', RPM_RC), ('RPM_DB', RPM_DB)):
    AUDITOR_SOURCE += name + '=' + repr(value) + '\n'
AUDITOR_SOURCE += 'DEPENDENCIES={key:set(value) for key,value in ' + repr({key: sorted(value) for key, value in sorted(DEPENDENCIES.items())}) + '.items()}\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
