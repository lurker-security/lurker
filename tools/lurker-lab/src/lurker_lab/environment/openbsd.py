"""Configure the documented OpenBSD prerequisite for native process maps."""

import inspect
import json
from pathlib import Path

from lurker_lab.common.records import atomic_json
from .openbsd_configuration import memory_configuration
from .packages import command


NATIVE_PYTHON = '/usr/local/bin/python3.14'


def protected_path(value, directory=False):
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('OpenBSD setup path is not canonical')
    for item in (path, *path.parents):
        info = item.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('OpenBSD setup path is not administrator controlled')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError('OpenBSD setup path has the wrong type')
    if not directory and info.st_nlink != 1:
        raise ValueError('OpenBSD setup record has multiple hard links')
    return path


def configure_memory(action, uid, owner):
    import hashlib
    import json
    import os
    from pathlib import Path
    import platform
    import stat
    import subprocess
    import tempfile

    if platform.system() != 'OpenBSD' or os.geteuid() != 0 or type(uid) is not int or uid <= 0 or action not in {'inspect', 'apply'}:
        raise ValueError('OpenBSD memory settings require the native administrator')
    if (not isinstance(owner, dict) or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or owner['schema'] != 1 or owner['uid'] != uid or owner['host_id'] != 'openbsd'):
        raise ValueError('OpenBSD memory settings have an invalid machine owner')

    def check_owner():
        active = protected_path('/var/db/lurker-lab/active', True)
        if (json.loads(protected_path(active/'owner.json').read_bytes()) != owner
                or protected_path(active/'token').read_text().strip() != owner['token']):
            raise ValueError('OpenBSD memory settings do not own the active machine lock')
        boot = query('kern.boottime')
        if boot != owner['boot']:
            raise ValueError('OpenBSD memory settings have a different boot identity')

    def query(name):
        # These fixed read-only queries do not own a mutable native operation.
        result = subprocess.run(['/sbin/sysctl', '-n', name], capture_output=True, text=True, timeout=10,
                                env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'})
        if result.returncode != 0 or result.stderr or not result.stdout.strip():
            raise ValueError('OpenBSD native kernel setting is unavailable')
        return result.stdout.strip()

    def read_configuration():
        protected_path('/etc', True)
        config = Path('/etc/sysctl.conf')
        if not os.path.lexists(config):
            return b'', None
        protected_path(config)
        descriptor = os.open(config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_size > 1024**2:
                raise ValueError('OpenBSD sysctl configuration exceeds its input bound')
            data = os.read(descriptor, 1024**2+1)
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            identity = tuple(getattr(before, field) for field in fields)
            if identity != tuple(getattr(os.fstat(descriptor), field) for field in fields) or len(data) != before.st_size:
                raise ValueError('OpenBSD sysctl configuration changed during observation')
        finally:
            os.close(descriptor)
        return data, identity

    protected_path('/sbin/sysctl')
    check_owner()
    live, level = query('kern.allowkmem'), query('kern.securelevel')
    if live not in {'0', '1'} or level not in {'-1', '0', '1', '2'}:
        raise ValueError('OpenBSD memory settings have an unknown native value')
    original, identity = read_configuration()
    at_boot, updated = memory_configuration(original)
    changed = action == 'apply' and original != updated
    backup = None
    if changed:
        check_owner()
        if read_configuration() != (original, identity):
            raise ValueError('OpenBSD sysctl configuration changed before publication')
        directory = Path('/var/db/lurker-lab/openbsd-settings')
        if not directory.exists():
            protected_path(directory.parent, True)
            directory.mkdir(mode=0o700)
        protected_path(directory, True)
        backup = directory/('sysctl-'+hashlib.sha256(original).hexdigest()+'.conf')
        if backup.exists():
            if protected_path(backup).read_bytes() != original:
                raise ValueError('OpenBSD sysctl backup differs from its content identity')
        else:
            descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'wb') as output:
                output.write(original)
                output.flush()
                os.fsync(output.fileno())
        descriptor, temporary = tempfile.mkstemp(prefix='.lurker-lab-sysctl-', dir='/etc')
        try:
            with os.fdopen(descriptor, 'wb') as output:
                output.write(updated)
                output.flush()
                if identity:
                    os.fchown(output.fileno(), identity[3], identity[4])
                os.fchmod(output.fileno(), stat.S_IMODE(identity[2]) if identity else 0o644)
                os.fsync(output.fileno())
            check_owner()
            if read_configuration() != (original, identity):
                raise ValueError('OpenBSD sysctl configuration changed before replacement')
            os.replace(temporary, '/etc/sysctl.conf')
            parent = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        current, _ = read_configuration()
        if current != updated:
            raise ValueError('OpenBSD sysctl publication differs from its planned bytes')
        at_boot, _ = memory_configuration(current)
    check_owner()
    return {'allowkmem': live, 'securelevel': level, 'at_boot': at_boot, 'reboot_required': live != '1',
            'changed': changed, 'configuration_before_sha256': hashlib.sha256(original).hexdigest(),
            'configuration_existed': identity is not None, 'backup': str(backup) if backup else None}


SETTINGS = '\n'.join((inspect.getsource(memory_configuration), inspect.getsource(protected_path),
                      inspect.getsource(configure_memory), 'import json, sys',
                      'print(json.dumps(configure_memory(sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]))))'))


def snapshot(identity, owner, action='inspect'):
    protected_path(NATIVE_PYTHON)
    result = command([identity.sudo, '-n', NATIVE_PYTHON, '-I', '-S', '-B', '-c', SETTINGS,
                      action, str(identity.uid), json.dumps(owner, sort_keys=True)])
    return json.loads(result.stdout)


def prepare(identity, journal, *, apply, owner):
    before = snapshot(identity, owner)
    changes = []
    if before['at_boot'] != '1' and apply:
        step = {'id': 'openbsd-memory-maps', 'owner': 'root', 'before': before,
                'requested': {'at_boot': '1'}, 'status': 'started'}
        path = Path(journal)/'openbsd-memory-maps.json'
        atomic_json(path, step)
        observed = snapshot(identity, owner, 'apply')
        if observed['at_boot'] != '1':
            raise RuntimeError('OpenBSD map inspection boot setting was not configured')
        step.update(observed=observed, status='reboot-required' if observed['reboot_required'] else 'ready')
        atomic_json(path, step)
        changes.append(step)
        return changes, observed
    return changes, before
