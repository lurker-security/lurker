"""Assemble fixed RPM inspection code for the administrator's OS Python."""

import inspect

from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from .bundles import load_json
from .cpio import inspect_newc
from .linux_guard import guard_owner, root_directory, root_path, save_record
from .linux_payload import PUBLIC, validate_files
from .native_probe import NativeProbeTimeout, native_query
from .pkg_inputs import administrator_file
from .rpm_headers import (DEPENDENCIES, FILE_TAGS, HEADER_QUERY, HOOKS, IDENTITY, REQUIRES_QUERY, RPMLIB,
                          dependency_inventory, header_inventory, scalar)
from .rpm_package import RPM, RPM2CPIO, RPM_MACROS, RPM_RC, inspect_rpm
from .schema import digest, evidence_path, fields, text
from .unix_stage import link_target, resolve_link


RPM_DB = '/usr/lib/sysimage/rpm'
FUNCTIONS = (unique_object, reject_constant, load_json, sha256_file, fields, text, digest, evidence_path,
             link_target, resolve_link, validate_files, inspect_newc, scalar, header_inventory, dependency_inventory,
             administrator_file, NativeProbeTimeout, native_query, root_path, root_directory, save_record, guard_owner, inspect_rpm)
AUDITOR_SOURCE = 'import hashlib,json,platform,re,stat,tarfile\nfrom pathlib import Path,PurePosixPath\n_probe_children=[]\n'
for name, value in (('IDENTITY', IDENTITY), ('HOOKS', HOOKS), ('FILE_TAGS', FILE_TAGS), ('HEADER_QUERY', HEADER_QUERY),
                    ('REQUIRES_QUERY', REQUIRES_QUERY), ('RPMLIB', RPMLIB), ('RPM', RPM), ('RPM2CPIO', RPM2CPIO),
                    ('RPM_MACROS', RPM_MACROS), ('RPM_RC', RPM_RC), ('RPM_DB', RPM_DB)):
    AUDITOR_SOURCE += name + '=' + repr(value) + '\n'
AUDITOR_SOURCE += 'PUBLIC=set(' + repr(sorted(PUBLIC)) + ')\n'
AUDITOR_SOURCE += 'DEPENDENCIES={key:set(value) for key,value in ' + repr({key: sorted(value) for key, value in sorted(DEPENDENCIES.items())}) + '.items()}\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
