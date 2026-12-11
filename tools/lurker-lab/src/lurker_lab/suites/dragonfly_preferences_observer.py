"""Read the assigned DragonFly directory mount and its administrator session."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from .bsd_preferences_observer import bsd_preferences_paths, bsd_preferences_sessions, preferences_observer
from .bundles import load_json
from .dragonfly_mount import read_dragonfly_mount
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_HAMMER2_BASE
from .mount_paths import mount_root_metadata, open_mount_directory
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_path
from .pkg_program import administrator_python


def dragonfly_preferences_paths(transaction):
    return bsd_preferences_paths(DRAGONFLY_PLAIN_HAMMER2_BASE, transaction)


def observe_dragonfly_preferences(request):
    import platform
    if (platform.system() != 'DragonFly' or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('mount', 'sessions', 'engine', 'lifetime')):
        raise ValueError('DragonFly preferences observer requires its fixed native request')
    owner = guard_owner(request['lock'])
    vault, mountpoint = dragonfly_preferences_paths(request['transaction'])
    if request['action'] == 'mount':
        result = read_dragonfly_mount(str(mountpoint))
        if result['filesystem'] != 'fuse' or result['readonly'] or result['root']['uid'] != owner['uid']:
            raise ValueError('DragonFly preferences observer requires its writable caller FUSE mount')
    else:
        fields = {'engine': ('process',), 'lifetime': ('process', 'supervisor')}
        result = bsd_preferences_sessions(vault, mountpoint, owner, root_path, extra_fields=fields.get(request['action'], ()))
    guard_owner(owner)
    return result


def administrator_preferences_observer_source():
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches, guard_owner,
                 mount_root_metadata, open_mount_directory, bsd_preferences_paths, bsd_preferences_sessions,
                 dragonfly_preferences_paths, read_dragonfly_mount, observe_dragonfly_preferences)
    source = ('import json,re,sys\nfrom pathlib import Path\n'
              f'DRAGONFLY_PLAIN_HAMMER2_BASE={DRAGONFLY_PLAIN_HAMMER2_BASE!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly preferences observation exceeds its bound')
 print(json.dumps(observe_dragonfly_preferences(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
    return source


def dragonfly_preferences_observer(owner, transaction):
    sudo = root_path('/usr/local/bin/sudo', single=True)
    return preferences_observer(sudo, administrator_python(), administrator_preferences_observer_source(), owner, transaction)
