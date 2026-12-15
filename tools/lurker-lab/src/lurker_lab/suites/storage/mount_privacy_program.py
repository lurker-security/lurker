"""Freeze the fixed OS-Python unrelated-account probe without SDK root imports."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.file_crypto.isolation_authority import native_guards
from lurker_lab.suites.file_crypto.isolation_root import root_record
from lurker_lab.suites.file_crypto.isolation_startup import startup_process, startup_query
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .payload_fixture import PAYLOAD_CONTROL_BASE, control_mount_signature, control_process_absent, drop_control_user
from .mount_privacy import (privacy_child, privacy_operation, privacy_packet, privacy_target_snapshot,
                            run_privacy_probe, validate_privacy_identity, validate_privacy_denials)


def administrator_mount_privacy_source(system):
    guards=native_guards(system)
    functions=[unique_object,reject_constant,load_json,guards.root_path,save_record]
    if system in {'FreeBSD','DragonFly'}:functions += [guards.boot_fields,guards.boot_matches]
    elif system in {'NetBSD','OpenBSD'}:functions += [guards.boot_identity]
    functions += [guards.guard_owner,NativeProbeTimeout,native_query,root_record,startup_query,startup_process,
                  mount_root_metadata,open_mount_directory,control_mount_signature,control_process_absent,
                  drop_control_user,privacy_target_snapshot,privacy_packet,privacy_child,validate_privacy_identity,validate_privacy_denials,
                  run_privacy_probe,privacy_operation]
    source='import json,os,stat,sys\n_probe_children=[]\nPAYLOAD_CONTROL_BASE='+repr(PAYLOAD_CONTROL_BASE)+'\n'
    source+='\n'.join(inspect.getsource(function) for function in functions)
    source+='''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('privacy request exceeds its byte bound')
 result=privacy_operation(load_json(raw))
except BaseException as error:
 for child in _probe_children:child.wait()
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__},sort_keys=True))
 raise SystemExit(1)
print(json.dumps(result,sort_keys=True,allow_nan=False))
'''
    if len(source.encode())>=64*1024:raise ValueError('fixed privacy administrator source exceeds its byte bound')
    return source
