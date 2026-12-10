"""Read the OpenBSD preferences mount and its root-owned CryFS session."""

import inspect
from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from .bundles import load_json
from .mount_paths import mount_root_metadata, open_mount_directory
from .openbsd_guard import administrator_python, boot_identity, guard_owner, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_plain_ffs import OPENBSD_PLAIN_FFS_BASE


def openbsd_preferences_paths(transaction):
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('OpenBSD preferences require the original fixture transaction')
    prefix = Path(OPENBSD_PLAIN_FFS_BASE) / transaction
    return prefix / 'backing/data/vault', prefix / 'payload/mount'


def observe_openbsd_preferences(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in ('mount', 'sessions')):
        raise ValueError('OpenBSD preferences observer requires its fixed native request')
    owner = guard_owner(request['lock'])
    vault, mountpoint = openbsd_preferences_paths(request['transaction'])
    if request['action'] == 'mount':
        return observe_openbsd_mount({'schema': 1, 'lock': owner, 'path': str(mountpoint)})
    runtime = Path(f'/var/run/lurker-folders-{owner["uid"]}')
    sessions = []
    if runtime.exists() or runtime.is_symlink():
        root_path(runtime, True)
        if runtime.lstat().st_mode & 0o077:
            raise ValueError('OpenBSD CryFS runtime is not private')
        for path in runtime.glob('session-*/session.json'):
            root_path(path, single=True)
            with path.open('rb') as stream:
                packet = stream.read(65537)
            if len(packet) > 65536:
                raise ValueError('OpenBSD CryFS session exceeds its observation limit')
            record = load_json(packet)
            if record.get('source') == str(vault) or record.get('mountpoint') == str(mountpoint):
                sessions.append({name: record[name] for name in (
                    'source', 'mountpoint', 'backend', 'readonly', 'source_identity', 'mounted_directory', 'mount_identity')})
    guard_owner(owner)
    return {'schema': 1, 'sessions': sessions}


def administrator_preferences_observer_source():
    functions = (unique_object, reject_constant, load_json, root_path, boot_identity, guard_owner,
                 mount_root_metadata, open_mount_directory, openbsd_preferences_paths,
                 observe_openbsd_mount, observe_openbsd_preferences)
    source = ('import json,re,sys\nfrom pathlib import Path\n'
              f'OPENBSD_PLAIN_FFS_BASE={OPENBSD_PLAIN_FFS_BASE!r}\n')
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD preferences observation exceeds its bound')
 print(json.dumps(observe_openbsd_preferences(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
    return source


def openbsd_preferences_observer(owner, transaction):
    sudo = root_path('/usr/local/bin/sudo', single=True)
    command = [str(sudo), '-n', '--', administrator_python(), '-I', '-S', '-B', '-c',
               administrator_preferences_observer_source()]

    def read(action):
        request = {'schema': 1, 'lock': owner, 'transaction': transaction, 'action': action}
        try:
            reply = subprocess.run(command, input=json_bytes(request), capture_output=True, timeout=15, check=False)
        except subprocess.TimeoutExpired as error:
            raise ValueError('OpenBSD preferences observer exceeded its deadline') from error
        value = load_json(reply.stdout) if 0 < len(reply.stdout) <= 65536 else {}
        if not isinstance(value, dict):
            raise ValueError('OpenBSD preferences observer returned an invalid native record')
        if reply.returncode or reply.stderr or value.get('schema') != 1:
            raise ValueError(value.get('problem', 'OpenBSD preferences observer refused its native check'))
        return value

    return read
