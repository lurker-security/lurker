"""Share the protected folder-session read for native BSD preferences cases."""

from pathlib import Path
import re
import subprocess

from lurker_lab.common.records import json_bytes
from .bundles import load_json


def bsd_preferences_paths(base, transaction):
    if not isinstance(transaction, str) or re.fullmatch('[a-f0-9]{32}', transaction) is None:
        raise ValueError('Preferences require the original fixture transaction')
    prefix = Path(base) / transaction
    return prefix / 'backing/data/vault', prefix / 'payload/mount'


def bsd_preferences_sessions(vault, mountpoint, owner, protected_path, *, include_process=False):
    runtime = Path(f'/var/run/lurker-folders-{owner["uid"]}')
    sessions = []
    if runtime.exists() or runtime.is_symlink():
        protected_path(runtime, True)
        if runtime.lstat().st_mode & 0o077:
            raise ValueError('BSD directory runtime is not private')
        for path in runtime.glob('session-*/session.json'):
            protected_path(path, single=True)
            with path.open('rb') as stream:
                packet = stream.read(65537)
            if len(packet) > 65536:
                raise ValueError('BSD directory session exceeds its observation limit')
            record = load_json(packet)
            if record.get('source') == str(vault) or record.get('mountpoint') == str(mountpoint):
                fields = ('source', 'mountpoint', 'backend', 'readonly', 'source_identity', 'mounted_directory', 'mount_identity')
                if include_process:
                    fields += ('process',)
                sessions.append({name: record[name] for name in fields})
    return {'schema': 1, 'sessions': sessions}


def preferences_observer(sudo, python, program, owner, transaction):
    command = [str(sudo), '-n', '--', python, '-I', '-S', '-B', '-c', program]

    def read(action):
        request = {'schema': 1, 'lock': owner, 'transaction': transaction, 'action': action}
        try:
            reply = subprocess.run(command, input=json_bytes(request), capture_output=True, timeout=15, check=False)
        except subprocess.TimeoutExpired as error:
            raise ValueError('Native preferences observer exceeded its deadline') from error
        value = load_json(reply.stdout) if 0 < len(reply.stdout) <= 65536 else {}
        if not isinstance(value, dict):
            raise ValueError('Preferences observer returned an invalid native record')
        if reply.returncode or reply.stderr or value.get('schema') != 1:
            raise ValueError(value.get('problem', 'Preferences observer refused its native check'))
        return value

    return read
