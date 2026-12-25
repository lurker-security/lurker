"""Fixed administrator guards and journals for native Mac app transactions."""

from lurker_lab.suites.bundles import load_json


class MacNativeTimeout(Exception):
    def __init__(self, activity):
        super().__init__('native Mac operation exceeded its observation deadline')
        self.activity = activity


_mac_children = []


def boot_fields(value):
    import re
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError('invalid native Mac boot identity')
    value = value.strip()
    if re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', value):
        if value == '00000000-0000-0000-0000-000000000000':
            raise ValueError('native Mac boot UUID is nil')
        return value.upper()
    match = re.fullmatch(r'\{\s*sec\s*=\s*([0-9]{1,20}),\s*usec\s*=\s*([0-9]{1,6})\s*\}(?:[ \t]+[^\r\n\x00]*)?', value)
    if match is None or any(char in value for char in '\r\n\x00'):
        raise ValueError('native Mac boot identity lacks its numeric kernel fields')
    seconds, microseconds = map(int, match.groups())
    if not 0 < seconds < 2**63 or not 0 <= microseconds < 1000000:
        raise ValueError('native Mac boot fields are outside their bounds')
    return seconds, microseconds


def case_directory(job):
    """Resolve one system link at the filesystem root. Reject links in the job tree."""
    import os
    from pathlib import Path
    import stat

    path = Path(job)
    if not path.is_absolute() or len(path.parts) < 3 or '..' in path.parts:
        raise ValueError('Invalid Mac job directory.')
    root = Path(*path.parts[:2])
    info = root.lstat()
    if stat.S_ISLNK(info.st_mode):
        if info.st_uid != 0 or info.st_gid != 0:
            raise ValueError('The Mac system link must belong to root.')
        root = root.resolve(strict=True)
    physical = root.joinpath(*path.parts[2:])
    if physical != path.resolve(strict=True) or not os.path.samestat(physical.lstat(), path.lstat()):
        raise ValueError('The Mac job path contains another link.')
    return physical


def trusted_path(value, directory=False):
    import os
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('administrator Mac path is not canonical')
    # The OS assigns the parent's group to new directories and lock files.
    import subprocess
    lock = Path('/opt/srv/build/lurker/protected/lab/active')
    shared_paths = {lock / 'owner.json', lock / 'token', lock, *lock.parents} - {Path('/')}
    shared = []
    for entry in (path, *path.parents):
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('administrator Mac path has an unsafe owner, mode or link')
        if entry in shared_paths:
            if ((entry == lock and stat.S_IMODE(info.st_mode) != 0o700)
                    or (entry in (lock / 'owner.json', lock / 'token') and stat.S_IMODE(info.st_mode) != 0o600)):
                raise ValueError('The Mac host lock must be private')
            shared.append(str(entry))
        elif info.st_gid != 0:
            raise ValueError('administrator Mac path has an unexpected group')
    if shared:
        acl = subprocess.run(['/bin/ls', '-lde', *shared], capture_output=True, timeout=10,
                             env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
        if acl.returncode or acl.stderr or len(acl.stdout.splitlines()) != len(shared):
            raise ValueError('Shared Mac paths require an unambiguous mode without an ACL')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        raise ValueError('administrator Mac path has the wrong type or multiple links')
    return path


def trusted_directory(value, mode=0o755):
    import os
    from pathlib import Path
    path = Path(value)
    if not path.exists():
        trusted_directory(path.parent)
        path.mkdir(mode=mode)
        os.chown(path, 0, 0, follow_symlinks=False)
        path.chmod(mode)
    return trusted_path(path, True)


def save_record(path, value):
    import json
    import os
    from pathlib import Path
    import tempfile
    path = Path(path)
    trusted_path(path.parent, True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write((json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8'))
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        temporary = None
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def guard_owner(owner, *, recovery_boot=None):
    import hashlib
    import json
    import os
    from pathlib import Path
    import re
    import subprocess
    import sys
    if (os.geteuid() != 0 or sys.platform != 'darwin' or not isinstance(owner, dict)
            or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or type(owner['schema']) is not int or owner['schema'] != 1 or owner['host_id'] != 'macos'
            or type(owner['uid']) is not int or owner['uid'] <= 0
            or not isinstance(owner['token'], str) or re.fullmatch('[a-f0-9]{32}', owner['token']) is None
            or not isinstance(owner['machine'], str) or re.fullmatch('[a-f0-9]{64}', owner['machine']) is None
            or not isinstance(owner['operation'], str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}', owner['operation']) is None):
        raise ValueError('invalid native Mac administrator identity or owner')
    active = trusted_path('/opt/srv/build/lurker/protected/lab/active', True)
    record = trusted_path(active / 'owner.json')
    if record.stat().st_size > 32768 or load_json(record.read_bytes()) != owner:
        raise ValueError('native Mac transaction does not own the machine lock')
    token = trusted_path(active / 'token')
    if token.stat().st_size > 128 or token.read_text().strip() != owner['token']:
        raise ValueError('native Mac machine lock token changed')
    if Path('/private/etc/machine-id').is_file():
        machine = 'machine-id:' + trusted_path('/private/etc/machine-id').read_text().strip()
    elif Path('/private/etc/ssh/ssh_host_ed25519_key.pub').is_file():
        key = trusted_path('/private/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
        if len(key) < 2:
            raise ValueError('native Mac public host identity is malformed')
        machine = 'ssh-key:' + ' '.join(key[:2])
    else:
        native = subprocess.check_output(['/usr/sbin/sysctl', '-n', 'kern.hostuuid'], env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}, text=True).strip()
        if not native:
            raise ValueError('native Mac stable machine identity is unavailable')
        machine = 'native:' + native
    if hashlib.sha256(machine.encode()).hexdigest() != owner['machine']:
        raise ValueError('native Mac stable machine identity changed')
    expected_boot = boot_fields(owner['boot'] if recovery_boot is None else recovery_boot)
    # A retained transaction must still match the form of identity it recorded.
    kernel_field = 'kern.bootsessionuuid' if isinstance(expected_boot, str) else 'kern.boottime'
    boot = subprocess.check_output(['/usr/sbin/sysctl', '-n', kernel_field],
                                   env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TZ': 'UTC'}, text=True)
    if boot_fields(boot) != expected_boot:
        raise ValueError('native Mac transaction belongs to another boot')
    return active


def native_query(root, label, argv, timeout_seconds=30):
    import os
    from pathlib import Path
    import re
    import subprocess
    if (not isinstance(label, str) or re.fullmatch('[a-z][a-z0-9-]{0,63}', label) is None
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 7200):
        raise ValueError('invalid native Mac command label or deadline')
    allowed = {'/bin/ps', '/usr/bin/ditto', '/usr/bin/codesign', '/usr/sbin/lsof', '/usr/sbin/sysctl'}
    if not argv or argv[0] not in allowed or str(trusted_path(argv[0])) != argv[0]:
        raise ValueError('native Mac command is not an administrator-controlled OS tool')
    root = trusted_path(root, True) / label
    root.mkdir(mode=0o700)
    environment = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC'}
    save_record(root / 'intent.json', {'schema': 1, 'argv': argv, 'environment': environment, 'timeout_seconds': timeout_seconds})
    with (root / 'stdout.log').open('xb') as output, (root / 'stderr.log').open('xb') as errors:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=errors, env=environment,
                                 close_fds=True, start_new_session=True)
        activity = {'pid': child.pid, 'signature': '', 'signature_tz': 'UTC', 'operation': str(root), 'argv': argv}
        try:
            save_record(root / 'pid.json', {'pid': child.pid})
            if child.poll() is None:
                observed = subprocess.run(['/bin/ps', '-p', str(child.pid), '-o', 'lstart='], env=environment, capture_output=True, text=True)
                activity['signature'] = observed.stdout.strip() if observed.returncode == 0 else ''
            save_record(root / 'process.json', activity)
            exit_value = child.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            _mac_children.append(child)
            save_record(root / 'retained.json', activity)
            raise MacNativeTimeout(activity)
        except BaseException:
            # Preserve the original child even if journal persistence fails.
            try:
                child.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                _mac_children.append(child)
                raise MacNativeTimeout(activity)
            raise
    if (root / 'stdout.log').stat().st_size > 1024**2 or (root / 'stderr.log').stat().st_size > 1024**2:
        raise ValueError('native Mac command output exceeds its bounded protocol')
    result = {'exit': exit_value, 'stdout': (root / 'stdout.log').read_text(), 'stderr': (root / 'stderr.log').read_text()}
    save_record(root / 'result.json', result)
    return result
