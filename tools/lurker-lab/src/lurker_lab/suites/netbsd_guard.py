"""Check the native NetBSD administrator boundary and active machine owner."""

from .bundles import load_json


def root_path(value, directory=False, single=False, *, file_gid=0):
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('administrator NetBSD path is not canonical')
    if type(file_gid) is not int or file_gid < 0 or (directory and file_gid != 0):
        raise ValueError('administrator NetBSD path has an invalid expected file group')
    for entry in (path, *path.parents):
        info = entry.lstat()
        expected_gid = file_gid if entry == path else 0
        if info.st_uid != 0 or info.st_gid != expected_gid or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('administrator NetBSD path has an unsafe owner, group, mode or link')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or (single and info.st_nlink != 1):
        raise ValueError('administrator NetBSD path has the wrong type or link count')
    # Base-system tools legitimately have multiple hard links. Transaction
    # records and sealed candidate bytes opt into the single-link requirement.
    return path


def root_directory(value, mode=0o700):
    from pathlib import Path
    path = Path(value)
    if not path.exists():
        root_directory(path.parent, 0o755)
        path.mkdir(mode=mode)
        path.chmod(mode)
    return root_path(path, True)


def boot_identity():
    import ctypes
    from pathlib import Path
    import platform
    if platform.system() != 'NetBSD' or platform.machine() not in {'amd64', 'x86_64', 'aarch64', 'arm64'} or ctypes.sizeof(ctypes.c_long) != 8:
        raise ValueError('NetBSD boot identity requires a supported native 64-bit ABI')

    class Timespec(ctypes.Structure):
        _fields_ = [('tv_sec', ctypes.c_int64), ('tv_nsec', ctypes.c_long)]

    library = root_path(Path('/usr/lib/libc.so').resolve(strict=True))
    native = ctypes.CDLL(str(library), use_errno=True)
    query = native.sysctlbyname
    query.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    query.restype = ctypes.c_int
    size = ctypes.c_size_t()
    if query(b'kern.boottime', None, ctypes.byref(size), None, 0) != 0 or size.value != ctypes.sizeof(Timespec):
        raise ValueError('NetBSD native boot timespec has an unknown size')
    value = Timespec()
    if (query(b'kern.boottime', ctypes.byref(value), ctypes.byref(size), None, 0) != 0
            or size.value != ctypes.sizeof(Timespec) or value.tv_sec <= 0 or not 0 <= value.tv_nsec < 1000000000):
        raise ValueError('NetBSD native boot timespec is unavailable or invalid')
    # Match the existing machine lock, which uses sysctl -n kern.boottime.
    return str(value.tv_sec)


def confirmed_netbsd_handoff(active, owner, boot):
    import os
    import re

    marker = active / 'reboot-handoff'
    if not (marker / 'boot').exists():
        return False
    previous = root_path(marker / 'from', single=True).read_text().strip()
    return (re.fullmatch('[1-9][0-9]{0,18}', previous) is not None and previous != boot
            and load_json(root_path(marker / 'owner.json', single=True).read_bytes()) == owner
            and root_path(marker / 'release', single=True).read_text().strip() == os.uname().release
            and root_path(marker / 'boot', single=True).read_text().strip() == boot)


def guard_owner(owner, *, allow_confirmed_reboot=False):
    import hashlib
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    if (os.geteuid() != 0 or platform.system() != 'NetBSD' or not isinstance(owner, dict)
            or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or type(owner['schema']) is not int or owner['schema'] != 1 or type(owner['uid']) is not int or owner['uid'] <= 0
            or owner['host_id'] != 'netbsd' or not isinstance(owner['token'], str) or re.fullmatch('[a-f0-9]{32}', owner['token']) is None
            or not isinstance(owner['machine'], str) or re.fullmatch('[a-f0-9]{64}', owner['machine']) is None
            or not isinstance(owner['operation'], str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}', owner['operation']) is None
            or not isinstance(owner['boot'], str) or re.fullmatch('[1-9][0-9]{0,18}', owner['boot']) is None):
        raise ValueError('invalid NetBSD administrator or machine-lock identity')
    active = root_path('/var/db/lurker-lab/active', True)
    if load_json(root_path(active/'owner.json', single=True).read_bytes()) != owner or root_path(active/'token', single=True).read_text().strip() != owner['token']:
        raise ValueError('NetBSD administrator operation does not own the active machine lock')
    if Path('/etc/machine-id').is_file():
        machine = 'machine-id:' + root_path('/etc/machine-id', single=True).read_text().strip()
    else:
        key = root_path('/etc/ssh/ssh_host_ed25519_key.pub', single=True).read_text().split()
        if len(key) < 2 or key[0] != 'ssh-ed25519':
            raise ValueError('NetBSD native machine key is malformed')
        machine = 'ssh-key:' + ' '.join(key[:2])
    boot = boot_identity()
    if (hashlib.sha256(machine.encode()).hexdigest() != owner['machine']
            or boot != owner['boot'] and not (allow_confirmed_reboot and confirmed_netbsd_handoff(active, owner, boot))):
        raise ValueError('NetBSD machine or boot identity changed')
    pwd.getpwuid(owner['uid'])
    return owner


def administrator_python():
    from pathlib import Path
    for minor in range(15, 10, -1):
        path = Path('/usr/pkg/bin/python3.' + str(minor))
        if path.exists():
            selected = root_path(path.resolve(strict=True), single=True)
            if selected.parent != Path('/usr/pkg/bin') or selected.name != path.name or not selected.stat().st_mode & 0o111:
                raise ValueError('NetBSD administrator Python is outside its versioned native package prefix')
            return str(selected)
    raise ValueError('NetBSD native administrator Python is unavailable; apply the setup profile')
