"""Private paths for standalone controls, including scripts run with Python -I."""

import os
from pathlib import Path
import stat
import sys


BASE = Path('/opt/srv/build/lurker' if sys.platform == 'darwin' else '/srv/build/lurker')


def workspace(area='test'):
    if area not in ('test', 'results') or not 0 < os.getuid() == os.geteuid():
        raise ValueError('The workspace requires the login user')
    root = BASE / 'workspace'
    if root.resolve(strict=True) != root:
        raise ValueError('The workspace path changed')
    for path in (root, root / area):
        if path != root:
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if info.st_uid != os.getuid() or info.st_mode != 0o40700:
            raise ValueError('The workspace requires private login directories')
    return root / area


def protected(area='lab'):
    if area not in ('lab', 'tmp') or os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError('The protected directory requires root')
    root = BASE / 'protected'
    for path in (*reversed(root.parents), root, root / area):
        if path == root / area:
            path.mkdir(mode=0o700 if area == 'tmp' else 0o755, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError('Unsafe protected directory')
    if area == 'tmp' and stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Root checks require a private temporary directory')
    return root / area


def fixture_parent():
    return protected() if os.geteuid() == 0 else workspace()


def publish_json(relative, value):
    """Publish one new standalone receipt. Only the workspace owner writes it."""
    import json

    relative = Path(relative)
    if relative.is_absolute() or '..' in relative.parts or relative.suffix != '.json':
        raise ValueError('Expected a relative evidence file name')
    data = (json.dumps(value, indent=2, ensure_ascii=False) + '\n').encode()

    def write():
        parent = workspace('results')
        for name in relative.parts[:-1]:
            parent /= name
            parent.mkdir(mode=0o700, exist_ok=True)
            info = parent.lstat()
            if info.st_mode != 0o40700 or info.st_uid != os.getuid():
                raise ValueError('Unsafe evidence directory')
        path = parent / relative.name
        temporary = path.with_suffix('.tmp')
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(data)
        try:
            os.link(temporary, path)
        finally:
            temporary.unlink()

    if os.geteuid() == 0:
        import pwd
        protected()
        info = (BASE / 'workspace').lstat()
        if info.st_mode != 0o40700 or info.st_uid == 0:
            raise ValueError('Expected the private login workspace')
        account = pwd.getpwuid(info.st_uid)
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)
                write()
            except BaseException:
                os._exit(1)
            os._exit(0)
        if os.waitpid(pid, 0)[1] != 0:
            raise OSError('The login user could not publish the evidence')
    else:
        write()
    return BASE / 'workspace/results' / relative
