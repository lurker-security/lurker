"""Freeze a stdlib-only VM control; its SDK child executes after permanent drop."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.file_crypto.isolation_authority import native_guards
from lurker_lab.suites.file_crypto.isolation_root import root_record
from lurker_lab.suites.file_crypto.isolation_startup import startup_process, startup_query
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .payload_fixture import (PAYLOAD_CONTROL_BASE, control_commands, control_mount_signature, control_process_absent,
                              control_user_file, payload_control_operation, retire_payload_control, run_payload_control)
from .payload_fixture import control_worker_inputs
from .payload_fixture import drop_control_user
from .payload_mfs import control_mfs_provider, control_mfs_terminal
from lurker_lab.suites.openbsd.openbsd_mount import observe_openbsd_mount
from lurker_lab.suites.file_crypto.isolation_references import (bsd_file_references, linux_file_references, linux_root_users,
                                   other_bsd_file_references, root_references)


def administrator_payload_control_source(system):
    guards=native_guards(system)
    functions=[unique_object,reject_constant,load_json,guards.root_path,guards.root_directory,save_record]
    if system in {'FreeBSD','DragonFly'}:functions += [guards.boot_fields,guards.boot_matches]
    elif system in {'NetBSD','OpenBSD'}:functions += [guards.boot_identity]
    functions += [guards.guard_owner,NativeProbeTimeout,native_query,root_record,startup_query,startup_process,
                  open_mount_directory,mount_root_metadata,control_mount_signature,control_user_file,control_worker_inputs,control_commands,
                  control_process_absent,drop_control_user,linux_root_users,root_references,
                  observe_openbsd_mount,control_mfs_provider,control_mfs_terminal,
                  retire_payload_control,run_payload_control,payload_control_operation]
    source='import json,os,stat,sys\n_probe_children=[]\nPAYLOAD_CONTROL_BASE='+repr(PAYLOAD_CONTROL_BASE)+'\n'
    source+='\n'.join(inspect.getsource(function) for function in functions)
    for name,function in (('linux_file_references',linux_file_references),('bsd_file_references',bsd_file_references),
                          ('other_bsd_file_references',other_bsd_file_references)):
        source+='\n'+inspect.getsource(function).replace('def '+function.__name__+'(','def '+name+'(',1)
    source+='''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('payload control request exceeds its byte bound')
 result=payload_control_operation(load_json(raw))
 print(json.dumps(result,sort_keys=True,allow_nan=False))
except BaseException as error:
 for child in _probe_children:
  child.wait()
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__,'error':str(error)[:256]},sort_keys=True))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('payload control administrator source exceeds its bound')
    return source
