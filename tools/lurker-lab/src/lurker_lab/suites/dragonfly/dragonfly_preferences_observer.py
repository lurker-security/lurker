"""Read the assigned DragonFly directory mount and its administrator session."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_preferences_observer import bsd_preferences_paths, bsd_preferences_sessions, preferences_observer
from lurker_lab.suites.bundles import load_json
from .dragonfly_mount import read_dragonfly_mount
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_HAMMER2_BASE
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, confirmed_pkg_handoff, guard_owner, root_path
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


def dragonfly_preferences_paths(transaction):
    if isinstance(transaction, str) and '-' in transaction:
        token, _, backend = transaction.partition('-')
        if backend not in DIRECTORY_ENGINES:
            raise ValueError('DragonFly combined reboot requires a fixed directory engine')
        vault, mount = bsd_preferences_paths(DRAGONFLY_PLAIN_HAMMER2_BASE, token)
        return vault.parent.with_name('data-' + backend) / 'vault', mount.parent.with_name(backend) / 'mount'
    return bsd_preferences_paths(DRAGONFLY_PLAIN_HAMMER2_BASE, transaction)


def observe_dragonfly_preferences(request, *, allow_confirmed_reboot=False):
    import platform
    if (platform.system() != 'DragonFly' or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('mount', 'sessions', 'engine', 'lifetime')):
        raise ValueError('DragonFly preferences observer requires its fixed native request')
    boot_options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    owner = guard_owner(request['lock'], **boot_options)
    vault, mountpoint = dragonfly_preferences_paths(request['transaction'])
    if request['action'] == 'mount':
        result = read_dragonfly_mount(str(mountpoint))
        if result['filesystem'] != 'fuse' or result['readonly'] or result['root']['uid'] != owner['uid']:
            raise ValueError('DragonFly preferences observer requires its writable caller FUSE mount')
    else:
        fields = {'engine': ('process',), 'lifetime': ('process', 'supervisor')}
        result = bsd_preferences_sessions(vault, mountpoint, owner, root_path, extra_fields=fields.get(request['action'], ()))
    guard_owner(owner, **boot_options)
    return result


def administrator_preferences_observer_source(*, allow_confirmed_reboot=False):
    functions = (unique_object, reject_constant, load_json, root_path, boot_fields, boot_matches,
                 confirmed_pkg_handoff, guard_owner,
                 mount_root_metadata, open_mount_directory, bsd_preferences_paths, bsd_preferences_sessions,
                 dragonfly_preferences_paths, read_dragonfly_mount, observe_dragonfly_preferences)
    source = ('import json,re,sys\nfrom pathlib import Path\n'
              f'DRAGONFLY_PLAIN_HAMMER2_BASE={DRAGONFLY_PLAIN_HAMMER2_BASE!r}\n'
              f'DIRECTORY_ENGINES={DIRECTORY_ENGINES!r}\n'
              f'ALLOW_CONFIRMED_REBOOT={allow_confirmed_reboot!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly preferences observation exceeds its bound')
 print(json.dumps(observe_dragonfly_preferences(load_json(raw),allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
    return source


def dragonfly_preferences_observer(owner, transaction, *, allow_confirmed_reboot=False):
    sudo = root_path('/usr/local/bin/sudo', single=True)
    program = administrator_preferences_observer_source(allow_confirmed_reboot=allow_confirmed_reboot)
    return preferences_observer(sudo, administrator_python(), program, owner, transaction)
