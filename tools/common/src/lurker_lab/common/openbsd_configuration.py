"""Preserve native sysctl settings when enabling OpenBSD map inspection."""


import inspect
import json
import re
import subprocess


def memory_configuration(data):
    """Return the last configured value and an idempotent, bounded update."""
    if not isinstance(data, bytes) or len(data) > 1024**2 or b'\0' in data:
        raise ValueError('OpenBSD sysctl configuration is invalid or exceeds its bound')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('OpenBSD sysctl configuration is not UTF-8') from error
    value = None
    for line in text.splitlines():
        key, separator, item = line.partition('#')[0].partition('=')
        if key.strip() != 'kern.allowkmem':
            continue
        if not separator or item.strip() not in {'0', '1'}:
            raise ValueError('OpenBSD kern.allowkmem has an unknown assignment')
        value = item.strip()
    if value == '1':
        return value, data
    addition = b'\n# lurker-lab native process memory-map inspection\nkern.allowkmem=1\n'
    if len(data) + len(addition) > 1024**2:
        raise ValueError('OpenBSD sysctl update exceeds its configuration bound')
    return value, data + addition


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


def native_python():
    directory = protected_path('/usr/local/bin', True)
    python = (directory / 'python3').resolve(strict=True)
    if python.parent != directory or not re.fullmatch(r'python3(?:\.[0-9]+)?', python.name):
        raise ValueError('unexpected OpenBSD Python alias')
    return str(protected_path(python))


def observe_memory(uid, owner, publish=None):
    import hashlib
    import json
    import os
    from pathlib import Path
    import platform
    import stat
    import subprocess

    if platform.system() != 'OpenBSD' or os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ValueError('OpenBSD memory settings require the native administrator')
    if (not isinstance(owner, dict) or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or owner['schema'] != 1 or owner['uid'] != uid or owner['host_id'] != 'openbsd'):
        raise ValueError('OpenBSD memory settings have an invalid machine owner')

    def check_owner():
        active = protected_path('/srv/build/lurker/protected/lab/active', True)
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
    changed = publish is not None and original != updated
    backup = None
    if changed:
        backup = publish(original, updated, identity, check_owner, read_configuration)
        current, _ = read_configuration()
        if current != updated:
            raise ValueError('OpenBSD sysctl publication differs from its planned bytes')
        at_boot, _ = memory_configuration(current)
    check_owner()
    return {'allowkmem': live, 'securelevel': level, 'at_boot': at_boot, 'reboot_required': live != '1',
            'changed': changed, 'configuration_before_sha256': hashlib.sha256(original).hexdigest(),
            'configuration_existed': identity is not None, 'backup': str(backup) if backup else None}


OBSERVE = '\n'.join(inspect.getsource(fn) for fn in (memory_configuration, protected_path, observe_memory))
INSPECT = OBSERVE + '\nimport json, sys\nprint(json.dumps(observe_memory(int(sys.argv[1]), json.loads(sys.argv[2]))))'


def snapshot(identity, owner):
    result = subprocess.run([identity.sudo, '-n', native_python(), '-I', '-S', '-B', '-c', INSPECT,
                             str(identity.uid), json.dumps(owner, sort_keys=True)],
                            check=True, text=True, capture_output=True, timeout=120)
    return json.loads(result.stdout)
