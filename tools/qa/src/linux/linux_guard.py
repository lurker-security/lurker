"""Fixed Linux administrator path and live machine-lock checks."""

from lurker_lab.suites.bundles import load_json


def root_path(value, directory=False, *, single=True):
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('administrator Linux path is not canonical')
    lock = Path('/srv/build/lurker/protected/lab/active')
    shared = {lock / 'owner.json', lock / 'token', lock, *lock.parents} - {Path('/')}
    for entry in (path, *path.parents):
        info = entry.lstat()
        if (info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode)
                or (entry not in shared and info.st_gid != 0)):
            raise ValueError('administrator Linux path has an unsafe owner, group, mode or link')
        if ((entry == lock and stat.S_IMODE(info.st_mode) != 0o700)
                or (entry in (lock / 'owner.json', lock / 'token') and stat.S_IMODE(info.st_mode) != 0o600)):
            raise ValueError('The Linux host lock must be private')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and (not single or info.st_nlink == 1)):
        raise ValueError('administrator Linux path has the wrong type or multiple links')
    return path


def root_directory(value, mode=0o700):
    import os
    from pathlib import Path
    path = Path(value)
    if not path.exists():
        root_directory(path.parent, 0o755)
        path.mkdir(mode=mode)
        if path.lstat().st_gid != 0:
            os.chown(path, 0, 0, follow_symlinks=False)
        path.chmod(mode)
    return root_path(path, True)


def save_record(path, value):
    import json
    import os
    from pathlib import Path
    import tempfile
    root_path(path.parent, True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write((json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n').encode())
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


def confirmed_linux_handoff(active, owner, boot):
    import json
    import os
    import re
    marker = active / 'reboot-handoff'
    if not (marker / 'boot').exists():
        return False
    previous = root_path(marker / 'from').read_text().strip()
    return (re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', previous) is not None
            and previous != boot
            and json.loads(root_path(marker / 'owner.json').read_bytes()) == owner
            and root_path(marker / 'release').read_text().strip() == os.uname().release
            and root_path(marker / 'boot').read_text().strip() == boot)


def guard_owner(owner, *, allow_confirmed_reboot=False, recovery_boot=None):
    import hashlib
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    if (os.geteuid() != 0 or platform.system() != 'Linux' or not isinstance(owner, dict)
            or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or type(owner['schema']) is not int or owner['schema'] != 1 or type(owner['uid']) is not int or owner['uid'] <= 0
            or not isinstance(owner['token'], str) or re.fullmatch('[a-f0-9]{32}', owner['token']) is None
            or not isinstance(owner['machine'], str) or re.fullmatch('[a-f0-9]{64}', owner['machine']) is None
            or not isinstance(owner['operation'], str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}', owner['operation']) is None):
        raise ValueError('invalid Linux administrator or machine-lock identity')
    distributions = {'archlinux': 'arch', 'debian': 'debian', 'ubuntu': 'ubuntu', 'fedora': 'fedora', 'opensuse': 'opensuse-leap', 'gentoo': 'gentoo'}
    release = root_path(Path('/etc/os-release').resolve(strict=True)).read_text()
    ids = [line[3:].strip().strip('\'"') for line in release.splitlines() if line.startswith('ID=')]
    if owner['host_id'] not in distributions or ids != [distributions[owner['host_id']]]:
        raise ValueError('Linux machine lock differs from the native distribution')
    active = root_path('/srv/build/lurker/protected/lab/active', True)
    original = load_json(root_path(active/'owner.json').read_bytes())
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    confirmed = (allow_confirmed_reboot and boot != original['boot']
                 and owner in (original, original | {'boot': boot})
                 and ((owner == original and boot == recovery_boot) or confirmed_linux_handoff(active, original, boot)))
    if (owner != original and not confirmed) or root_path(active/'token').read_text().strip() != owner['token']:
        raise ValueError('Linux administrator operation does not own the active machine lock')
    if os.path.lexists('/etc/machine-id'):
        machine = 'machine-id:' + root_path('/etc/machine-id').read_text().strip()
    else:
        # Match the SSH preflight identity on OpenRC installations without a
        # machine ID. Only the public host key's type and data enter the hash.
        parts = root_path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
        if len(parts) < 2 or parts[0] != 'ssh-ed25519':
            raise ValueError('invalid native SSH host identity')
        machine = 'ssh-key:' + ' '.join(parts[:2])
    if (hashlib.sha256(machine.encode()).hexdigest() != owner['machine']
            or (boot != owner['boot'] and not confirmed)):
        raise ValueError('Linux machine or boot identity changed')
    pwd.getpwuid(owner['uid'])
    return owner


def administrator_python():
    from pathlib import Path
    import re
    path = root_path(Path('/usr/bin/python3').resolve(strict=True))
    if path == Path('/usr/bin/python-exec2c'):
        # Gentoo dispatches generic names through python-exec. Select its
        # administrator preference directly, so argv[0] cannot select a wrapper.
        config = Path('/etc/python-exec/python3.conf')
        if not config.exists():
            config = Path('/etc/python-exec/python-exec.conf')
        preferences = root_path(config.resolve(strict=True)).read_text()
        selected = None
        for line in preferences.splitlines():
            name = line.split('#', 1)[0].strip()
            if re.fullmatch(r'python3\.[0-9]+', name) and Path('/usr/bin', name).exists():
                selected = root_path(Path('/usr/bin', name).resolve(strict=True))
                break
        if selected is None:
            raise ValueError('Gentoo administrator configuration has no supported versioned OS Python')
        path = selected
    if (path.parent != Path('/usr/bin') or re.fullmatch(r'python3\.[0-9]+', path.name) is None
            or int(path.name.split('.')[1]) < 11 or not path.stat().st_mode & 0o111):
        raise ValueError('Linux administrator Python is outside the native OS binary prefix')
    return str(path)
