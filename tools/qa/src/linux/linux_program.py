"""Assemble the shared standard-library-only Linux administrator checks."""

import inspect

from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from lurker_lab.suites.bundles import load_json
from .linux_guard import confirmed_linux_handoff, guard_owner, root_directory, root_path, save_record
from lurker_lab.common.formats.linux_payload import PUBLIC, validate_files
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.schema import digest, evidence_path, fields, text
from lurker_lab.common.formats.unix_stage import link_target, resolve_link


FUNCTIONS = (unique_object, reject_constant, load_json, sha256_file, fields, text, digest, evidence_path,
             link_target, resolve_link, validate_files, administrator_file, NativeProbeTimeout, native_query,
             root_path, root_directory, save_record, confirmed_linux_handoff, guard_owner)
BASE_SOURCE = 'import hashlib,json,platform,re,stat,tarfile\nfrom pathlib import Path,PurePosixPath\n_probe_children=[]\n'
BASE_SOURCE += 'PUBLIC=set(' + repr(sorted(PUBLIC)) + ')\n'
BASE_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
