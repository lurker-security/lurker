"""Assemble fixed stdlib-only E11 administrator code for the selected native OS."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.suites.packages.elf_runtime import MAX_FILE, MAX_TOTAL, SYSTEMS, elf_header, file_identity
from .file_discovery import GPG_DIRECTORIES, OPENSSL_FALLBACKS, absolute_path, absent_candidates, discovery_candidates, runtime_candidates
from .isolation_authority import native_guards
from .isolation_files import copy_runtime_file, owned_directory, validate_runtime_file
from .isolation_input import public_input_bytes, public_input_packet, seed_public_input
from .isolation_root import ROOT_BASE, incomplete_devfs, inspect_prepared, prepare_process, prepare_root, retire_unprepared_root, retire_unstarted_root, root_operation, root_record, root_tree
from .isolation_spec import validate_isolation_spec
from .isolation_child import confined_child
from .isolation_devices import FILE_DEVICE_MODES, create_file_devices, device_tree_records, native_file_devices
from .isolation_devfs import (PREVIOUS_ROOT_BASE, parse_device_mounts, device_mounts, device_query, device_rulesets, devfs_view, expose_private_terminal,
                              inspect_devfs_lease, inspect_file_devfs, prepare_file_devfs, retire_file_devfs, retire_private_terminal)
from .isolation_references import (bsd_file_references, linux_file_references, linux_root_users,
                                   other_bsd_file_references, root_references)
from .isolation_startup import admit_confined_child, retire_startup_root, run_startup, startup_identity, startup_process, startup_query
from .isolation_terminal import observe_private_terminal, validate_private_terminal
from .isolation_case import FILE_CASE_COMMANDS, file_case_facts, run_file_case
from .isolation_case_operation import file_case_operation, inspect_file_case
from .isolation_commands import DEPENDENCY_DIAGNOSTICS, isolation_command
from .isolation_execution import run_isolated_file_command
from .isolation_execution_root import inspect_execution_root
from .isolation_retirement import retire_file_case
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.interfaces.terminal_protocol import (AUTHORIZATION, CREDENTIAL, CSI, OSC, terminal_diagnostics, terminal_echo,
                                terminal_prompt, visible_terminal_text)


def administrator_source(system, profile='lifecycle'):
    if profile not in ('lifecycle', 'file-case'):
        raise ValueError('unknown isolated administrator source profile')
    guards = native_guards(system)
    functions = [unique_object, reject_constant, load_json, absolute_path, discovery_candidates, runtime_candidates, absent_candidates,
                 file_identity, elf_header, validate_runtime_file, owned_directory, copy_runtime_file,
                 public_input_packet, public_input_bytes, seed_public_input, validate_isolation_spec,
                 native_file_devices, device_tree_records, create_file_devices, device_query, parse_device_mounts, device_mounts, device_rulesets,
                 devfs_view, inspect_devfs_lease, inspect_file_devfs, prepare_file_devfs, retire_file_devfs,
                 expose_private_terminal, retire_private_terminal,
                 guards.root_path, guards.root_directory, save_record]
    if system in {'FreeBSD', 'DragonFly'}:
        functions += [guards.boot_fields, guards.boot_matches]
        observation, reference = 'bsd_file_references', bsd_file_references
    elif system in {'NetBSD', 'OpenBSD'}:
        functions += [guards.boot_identity]
        observation, reference = 'other_bsd_file_references', other_bsd_file_references
    else:
        functions += [linux_root_users]
        observation, reference = 'linux_file_references', linux_file_references
    functions += [guards.guard_owner, NativeProbeTimeout, native_query, root_record, root_tree, prepare_process,
                  inspect_prepared, prepare_root, retire_unstarted_root, confined_child, root_references,
                  startup_query, startup_process, startup_identity, admit_confined_child, run_startup, retire_startup_root, incomplete_devfs, retire_unprepared_root, root_operation]
    if profile == 'file-case':
        excluded = {owned_directory, copy_runtime_file, seed_public_input, create_file_devices, prepare_file_devfs,
                    prepare_process, prepare_root, retire_unstarted_root, retire_unprepared_root, run_startup,
                    retire_startup_root, incomplete_devfs, root_operation}
        functions = [function for function in functions if function not in excluded]
        functions += [visible_terminal_text, terminal_prompt, terminal_echo, terminal_diagnostics,
                      validate_private_terminal, observe_private_terminal,
                      isolation_command, inspect_execution_root, run_isolated_file_command, file_case_facts,
                      run_file_case, retire_file_case, inspect_file_case, file_case_operation]
    source = 'import base64,binascii,errno,fcntl,hashlib,json,os,platform,posixpath,pwd,re,select,shutil,stat,struct,sys,termios,time\nfrom pathlib import Path,PurePosixPath\n_probe_children=[]\n'
    for name, value in (('ROOT_BASE', ROOT_BASE), ('PREVIOUS_ROOT_BASE', PREVIOUS_ROOT_BASE), ('MAX_FILE', MAX_FILE), ('MAX_TOTAL', MAX_TOTAL),
                        ('SYSTEMS', sorted(SYSTEMS)), ('GPG_DIRECTORIES', GPG_DIRECTORIES), ('OPENSSL_FALLBACKS', OPENSSL_FALLBACKS),
                        ('FILE_DEVICE_MODES', FILE_DEVICE_MODES), ('BITCOIN', BITCOIN), ('FILE_CASE_COMMANDS', FILE_CASE_COMMANDS),
                        ('DEPENDENCY_DIAGNOSTICS', DEPENDENCY_DIAGNOSTICS)):
        source += name + '=' + repr(value) + '\n'
    for name, pattern in (('AUTHORIZATION', AUTHORIZATION), ('CREDENTIAL', CREDENTIAL), ('OSC', OSC), ('CSI', CSI)):
        source += name + '=re.compile(' + repr(pattern.pattern) + ',' + str(pattern.flags) + ')\n'
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '\n' + inspect.getsource(reference).replace('def ' + reference.__name__ + '(', 'def ' + observation + '(', 1)
    source += '''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(2*1024*1024+1)
 if len(raw)>2*1024*1024:raise ValueError('isolated root request exceeds its byte bound')
 result=DISPATCH(load_json(raw))
 print(json.dumps(result,sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':str(error)[:256]},sort_keys=True))
 raise SystemExit(1)
'''.replace('DISPATCH(', ('file_case_operation' if profile == 'file-case' else 'root_operation')+'(')
    return source
