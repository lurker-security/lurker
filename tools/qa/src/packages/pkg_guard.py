"""FreeBSD and DragonFly administrator paths, boot identity and machine owner."""

from lurker_lab.suites.bundles import load_json


def root_path(value, directory=False, single=False):
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('administrator BSD path is not canonical')
    for entry in (path, *path.parents):
        info = entry.lstat()
        if (entry == Path('/var/run/lurker-run') and path.is_relative_to(entry / '0')
                and info.st_uid == 0 and info.st_mode == stat.S_IFDIR | 0o1777):
            continue
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('administrator BSD path has an unsafe owner, mode or link')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or (single and info.st_nlink != 1):
        raise ValueError('administrator BSD path has the wrong type or link count')
    return path


def root_directory(value, mode=0o700):
    from pathlib import Path
    path = Path(value)
    if not path.exists():
        root_directory(path.parent, 0o755)
        path.mkdir(mode=mode)
        path.chmod(mode)
    return root_path(path, True)


def boot_fields(value, system):
    import re
    if (system not in {'FreeBSD', 'DragonFly'} or not isinstance(value, str) or not 1 <= len(value) <= 256
            or any(ord(char) < 32 or ord(char) > 126 for char in value)):
        raise ValueError('native BSD boot identity is outside its text bound')
    match = re.fullmatch(r'\{ sec = ([1-9][0-9]{0,18}), (usec|nsec) = ([0-9]{1,9}) \} .+', value)
    unit = 'usec' if system == 'FreeBSD' else 'nsec'
    if match is None or match[2] != unit or int(match[3]) >= (1000000 if unit == 'usec' else 1000000000):
        raise ValueError('native BSD boot identity has an invalid time field')
    return int(match[1]), int(match[3])


def boot_matches(expected):
    import ctypes
    import platform
    system = platform.system()
    fields = boot_fields(expected, system)
    if platform.machine() not in {'amd64', 'x86_64', 'aarch64', 'arm64'} or ctypes.sizeof(ctypes.c_long) != 8:
        raise ValueError('native BSD boot observation requires a supported 64-bit ABI')
    # FreeBSD returns timeval and DragonFly returns timespec. Both native
    # 64-bit layouts contain two signed64 fields; their units differ above.
    value = (ctypes.c_int64 * 2)()
    size = ctypes.c_size_t(ctypes.sizeof(value))
    native = ctypes.CDLL(None, use_errno=True)
    query = native.sysctlbyname
    query.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    query.restype = ctypes.c_int
    if (query(b'kern.boottime', ctypes.byref(value), ctypes.byref(size), None, 0) != 0
            or size.value != ctypes.sizeof(value)):
        raise ValueError('native BSD boot record has an unavailable or unknown size')
    return fields == (value[0], value[1])


def pkg_boot_identity():
    import platform
    import subprocess

    tool = root_path('/sbin/sysctl')
    observed = subprocess.run([str(tool), '-n', 'kern.boottime'], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=True, timeout=10)
    boot = observed.stdout.strip()
    boot_fields(boot, platform.system())
    if observed.stderr or not boot_matches(boot):
        raise ValueError('Native BSD boot observation changed')
    return boot


def confirmed_pkg_handoff(active, owner, system):
    import os

    marker = active / 'reboot-handoff'
    if not (marker / 'boot').exists():
        return False
    previous = root_path(marker / 'from', single=True).read_text().strip()
    current = root_path(marker / 'boot', single=True).read_text().strip()
    boot_fields(previous, system)
    boot_fields(current, system)
    return (previous != current and current != owner['boot'] and boot_matches(current)
            and load_json(root_path(marker / 'owner.json', single=True).read_bytes()) == owner
            and root_path(marker / 'release', single=True).read_text().strip() == os.uname().release)


def guard_owner(owner, *, allow_confirmed_reboot=False, recovery_boot=None):
    import hashlib
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    system = platform.system()
    if (os.geteuid() != 0 or system not in {'FreeBSD', 'DragonFly'} or not isinstance(owner, dict)
            or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or type(owner['schema']) is not int or owner['schema'] != 1 or type(owner['uid']) is not int or owner['uid'] <= 0
            or owner['host_id'] != {'FreeBSD': 'freebsd', 'DragonFly': 'dragonflybsd'}[system]
            or not isinstance(owner['token'], str) or re.fullmatch('[a-f0-9]{32}', owner['token']) is None
            or not isinstance(owner['machine'], str) or re.fullmatch('[a-f0-9]{64}', owner['machine']) is None
            or not isinstance(owner['operation'], str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}', owner['operation']) is None):
        raise ValueError('invalid BSD administrator or machine-lock identity')
    boot_fields(owner['boot'], system)
    active = root_path('/var/db/lurker/lab/active', True)
    if (load_json(root_path(active / 'owner.json', single=True).read_bytes()) != owner
            or root_path(active / 'token', single=True).read_text().strip() != owner['token']):
        raise ValueError('BSD administrator operation does not own the active machine lock')
    if Path('/etc/machine-id').is_file():
        machine = 'machine-id:' + root_path('/etc/machine-id', single=True).read_text().strip()
    else:
        key = root_path('/etc/ssh/ssh_host_ed25519_key.pub', single=True).read_text().split()
        if len(key) < 2 or key[0] != 'ssh-ed25519':
            raise ValueError('native BSD machine key is malformed')
        machine = 'ssh-key:' + ' '.join(key[:2])
    if (hashlib.sha256(machine.encode()).hexdigest() != owner['machine']
            or not boot_matches(owner['boot'])
            and not (allow_confirmed_reboot and (
                recovery_boot is not None and boot_matches(recovery_boot) or confirmed_pkg_handoff(active, owner, system)))):
        raise ValueError('native BSD machine or boot identity changed')
    pwd.getpwuid(owner['uid'])
    return owner
