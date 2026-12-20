"""Assemble fixed NetBSD inspection code for the isolated native OS Python."""

import inspect

from lurker_lab.common.recipes.desktop_assets import DESKTOP_PATHS, bsd_conflicts
from lurker_lab.common.records import reject_constant, sha256_file, unique_object
from lurker_lab.common.formats.bsd_archive import complete_tar_stream, payload_links
from lurker_lab.common.formats.bsd_payload import validate_bsd_files
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .netbsd_context import NATIVE_TOOLS, verify_context
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from .netbsd_guard import administrator_python, boot_identity, guard_owner, root_directory, root_path
from lurker_lab.common.formats.netbsd_metadata import PREFIX, inspect_build_info, inspect_plist, validate_dependencies
from lurker_lab.common.formats.netbsd_package import CONTROLS, archive_inventory, inspect_netbsd
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.schema import digest, evidence_path, fields, text
from lurker_lab.common.formats.unix_stage import link_target, resolve_link
from lurker_lab.common.formats.pkg_package import runtime_setup


FUNCTIONS = (runtime_setup, unique_object, reject_constant, load_json, sha256_file, fields, text, digest, evidence_path,
             link_target, resolve_link, complete_tar_stream, payload_links, validate_bsd_files, validate_dependencies, inspect_build_info, inspect_plist,
             archive_inventory, inspect_netbsd, NativeProbeTimeout, native_query,
             root_path, root_directory, save_record, boot_identity, confirmed_bsd_handoff, guard_owner,
             administrator_python, verify_context, administrator_file, bsd_active_references)
CONFLICTS = bsd_conflicts(PREFIX)
AUDITOR_SOURCE = 'import hashlib,json,platform,re,stat,tarfile\nfrom pathlib import Path,PurePosixPath\n_probe_children=[]\n'
AUDITOR_SOURCE += "DESKTOP_PATHS=" + repr(sorted(DESKTOP_PATHS)) + "\nCONFLICTS=" + repr(CONFLICTS) + "\n"
AUDITOR_SOURCE += 'PREFIX=' + repr(PREFIX) + '\nCONTROLS=' + repr(CONTROLS) + '\n'
AUDITOR_SOURCE += 'NATIVE_TOOLS=' + repr(NATIVE_TOOLS) + '\n'
AUDITOR_SOURCE += '\n'.join(inspect.getsource(function) for function in FUNCTIONS)
