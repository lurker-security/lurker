"""Check OpenBSD administrator paths, native boot identity and machine owner."""

from lurker_build.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_build.common.records import load_json


def root_path(value, directory=False, single=False):
    from pathlib import Path
    import stat
    path = Path(value)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('administrator OpenBSD path is not canonical')
    for entry in (path, *path.parents):
        info = entry.lstat()
        # OpenBSD base files legitimately use group bin. Root ownership and
        # the absence of group/world write access define this native boundary.
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('administrator OpenBSD path has an unsafe owner, mode or link')
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or (single and info.st_nlink != 1):
        raise ValueError('administrator OpenBSD path has the wrong type or link count')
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
    import platform
    if platform.system() != 'OpenBSD' or platform.machine() not in {'amd64', 'arm64'} or ctypes.sizeof(ctypes.c_long) != 8:
        raise ValueError('OpenBSD boot identity requires a supported native 64-bit ABI')

    class Timeval(ctypes.Structure):
        _fields_ = [('tv_sec', ctypes.c_int64), ('tv_usec', ctypes.c_long)]

    # Use the OS libc already loaded by the protected native Python. The
    # public sysctl ABI uses CTL_KERN=1 and KERN_BOOTTIME=21 on OpenBSD.
    native = ctypes.CDLL(None, use_errno=True)
    query = native.sysctl
    query.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    query.restype = ctypes.c_int
    mib, size = (ctypes.c_int*2)(1, 21), ctypes.c_size_t()
    if query(mib, 2, None, ctypes.byref(size), None, 0) != 0 or size.value != ctypes.sizeof(Timeval):
        raise ValueError('OpenBSD native boot timeval has an unknown size')
    value = Timeval()
    if (query(mib, 2, ctypes.byref(value), ctypes.byref(size), None, 0) != 0 or size.value != ctypes.sizeof(Timeval)
            or value.tv_sec <= 0 or not 0 <= value.tv_usec < 1000000):
        raise ValueError('OpenBSD native boot timeval is unavailable or invalid')
    return str(value.tv_sec)


def guard_owner(owner, *, allow_confirmed_reboot=False, recovery_boot=None):
    import hashlib
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    if (os.geteuid() != 0 or platform.system() != 'OpenBSD' or not isinstance(owner, dict)
            or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or type(owner['schema']) is not int or owner['schema'] != 1 or type(owner['uid']) is not int or owner['uid'] <= 0
            or owner['host_id'] != 'openbsd' or not isinstance(owner['token'], str) or re.fullmatch('[a-f0-9]{32}', owner['token']) is None
            or not isinstance(owner['machine'], str) or re.fullmatch('[a-f0-9]{64}', owner['machine']) is None
            or not isinstance(owner['operation'], str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9-]{0,127}', owner['operation']) is None
            or not isinstance(owner['boot'], str) or re.fullmatch('[1-9][0-9]{0,18}', owner['boot']) is None):
        raise ValueError('invalid OpenBSD administrator or machine-lock identity')
    active = root_path('/srv/build/lurker/protected/lab/active', True)
    if load_json(root_path(active/'owner.json', single=True).read_bytes()) != owner or root_path(active/'token', single=True).read_text().strip() != owner['token']:
        raise ValueError('OpenBSD administrator operation does not own the active machine lock')
    if Path('/etc/machine-id').is_file():
        value = root_path('/etc/machine-id', single=True).read_text().strip()
        if not value:
            raise ValueError('OpenBSD native machine identity is empty')
        machine = 'machine-id:'+value
    else:
        key = root_path('/etc/ssh/ssh_host_ed25519_key.pub', single=True).read_text().split()
        if len(key) < 2 or key[0] != 'ssh-ed25519':
            raise ValueError('OpenBSD native machine key is malformed')
        machine = 'ssh-key:'+' '.join(key[:2])
    boot = boot_identity()
    if (hashlib.sha256(machine.encode()).hexdigest() != owner['machine']
            or boot != owner['boot'] and not (allow_confirmed_reboot and (
                boot == recovery_boot or confirmed_bsd_handoff(active, owner, boot, root_path)))):
        raise ValueError('OpenBSD machine or boot identity changed')
    pwd.getpwuid(owner['uid'])
    return owner


def administrator_python():
    """Resolve the package alias inside the protected native bin directory."""
    import re
    directory = root_path('/usr/local/bin', directory=True)
    selected = (directory / 'python3').resolve(strict=True)
    match = re.fullmatch(r'python3\.([0-9]+)', selected.name)
    if selected.parent != directory or not match or int(match[1]) < 11:
        raise ValueError('unexpected OpenBSD Python alias')
    if not root_path(selected, single=True).stat().st_mode & 0o111:
        raise ValueError('OpenBSD native administrator Python is unavailable')
    return str(selected)
