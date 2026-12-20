"""Assemble fixed OpenBSD administrator inspection code without site packages."""

import inspect

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS, bsd_conflicts
from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from lurker_lab.common.formats.bsd_archive import complete_tar_stream, payload_links
from lurker_lab.common.formats.bsd_payload import validate_bsd_files
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .openbsd_context import verify_context
from lurker_lab.common.openbsd_guard import administrator_python, boot_identity, guard_owner, root_directory, root_path
from lurker_lab.common.recipes.openbsd_inputs import NATIVE_TOOLS, PERL_ROOTS, boot_relinked_path, native_toolchain, relink_input, stock_relink_archive
from lurker_lab.common.formats.openbsd_metadata import PREFIX, inspect_plist, validate_dependencies, validate_wantlibs
from lurker_lab.common.formats.openbsd_package import CONTROLS, archive_inventory, inspect_openbsd, raw_headers
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.schema import digest, evidence_path, fields, text
from lurker_lab.common.formats.unix_stage import link_target, resolve_link
from lurker_lab.common.formats.pkg_package import runtime_setup


FUNCTIONS = (runtime_setup, unique_object, reject_constant, load_json, sha256_file, fields, text, digest, evidence_path,
             link_target, resolve_link, complete_tar_stream, payload_links, validate_bsd_files, validate_dependencies, validate_wantlibs,
             inspect_plist, raw_headers, archive_inventory, inspect_openbsd, NativeProbeTimeout, native_query,
             root_path, root_directory, save_record, boot_identity, confirmed_bsd_handoff, guard_owner, administrator_python,
             administrator_file, native_toolchain, open_mount_directory, boot_relinked_path, stock_relink_archive, relink_input,
             verify_context, bsd_active_references)
CONFLICTS = bsd_conflicts(PREFIX)
AUDITOR_SOURCE = 'import base64,hashlib,json,platform,re,stat,tarfile\nfrom pathlib import Path,PurePosixPath\n_probe_children=[]\n'
for name, value in (('PREFIX', PREFIX), ('CONTROLS', CONTROLS), ('NATIVE_TOOLS', NATIVE_TOOLS), ('PERL_ROOTS', PERL_ROOTS),
                    ('DESKTOP_PATHS', sorted(DESKTOP_PATHS)), ('CONFLICTS', CONFLICTS)):
    AUDITOR_SOURCE += name+'='+repr(value)+'\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
