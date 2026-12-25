"""Read the OpenBSD preferences mount and its root-owned CryFS session."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_preferences_observer import bsd_preferences_paths, bsd_preferences_sessions, preferences_observer
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.openbsd_guard import administrator_python, boot_identity, guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_plain_ffs import OPENBSD_PLAIN_FFS_BASE


def openbsd_preferences_paths(transaction):
    return bsd_preferences_paths(OPENBSD_PLAIN_FFS_BASE, transaction)


def observe_openbsd_preferences(request, *, allow_confirmed_reboot=False):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('mount', 'sessions')):
        raise ValueError('OpenBSD preferences observer requires its fixed native request')
    boot_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    owner = guard_owner(request['lock'], **boot_options)
    vault, mountpoint = openbsd_preferences_paths(request['transaction'])
    if request['action'] == 'mount':
        return observe_openbsd_mount({'schema': 1, 'lock': owner, 'path': str(mountpoint)}, **boot_options)
    result = bsd_preferences_sessions(vault, mountpoint, owner, root_path, extra_fields=("process", "supervisor"))
    guard_owner(owner, **boot_options)
    return result


def administrator_preferences_observer_source(*, allow_confirmed_reboot=False):
    functions = (unique_object, reject_constant, load_json, root_path, boot_identity, confirmed_bsd_handoff, guard_owner,
                 mount_root_metadata, open_mount_directory, bsd_preferences_paths, bsd_preferences_sessions, openbsd_preferences_paths,
                 observe_openbsd_mount, observe_openbsd_preferences)
    source = ('import json,re,sys\nfrom pathlib import Path\n'
              f'OPENBSD_PLAIN_FFS_BASE={OPENBSD_PLAIN_FFS_BASE!r}\nALLOW_CONFIRMED_REBOOT={allow_confirmed_reboot!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD preferences observation exceeds its bound')
 print(json.dumps(observe_openbsd_preferences(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
    return source


def openbsd_preferences_observer(owner, transaction, *, allow_confirmed_reboot=False):
    sudo = root_path('/usr/local/bin/sudo', single=True)
    program = administrator_preferences_observer_source(allow_confirmed_reboot=allow_confirmed_reboot)
    return preferences_observer(sudo, administrator_python(), program, owner, transaction)
