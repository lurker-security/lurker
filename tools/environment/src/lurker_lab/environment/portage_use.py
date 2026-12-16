"""Publish the scoped native Gentoo desktop dependency configuration."""

import hashlib
import inspect
import json
from pathlib import Path

from lurker_lab.common.records import atomic_json
from .packages import command
from .protected_install import trusted_path


PREVIOUS = (b'# Managed by lurker-lab. Keep unrelated package.use files.\n'
            b'media-libs/libglvnd X\n'
            b'media-libs/mesa X wayland\n'
            b'x11-libs/libxkbcommon X wayland\n'
            b'x11-base/xorg-server xvfb\n')

# Match Gentoo's Wayland Mesa binary. Xvfb doesn't need login session management.
CONTENT = (b'# Managed by lurker-lab. Keep unrelated package.use files.\n'
           b'media-libs/libglvnd X\n'
           b'media-libs/mesa X wayland vulkan\n'
           b'media-libs/freetype harfbuzz\n'
           b'x11-libs/libxkbcommon X wayland\n'
           b'x11-base/xorg-server xvfb -elogind\n')


def configure(action, owner):
    import hashlib
    import json
    import os
    from pathlib import Path
    import platform
    import re
    import stat
    import tempfile

    if action not in {'inspect', 'apply'} or os.geteuid() != 0 or platform.system() != 'Linux':
        raise ValueError('Gentoo USE configuration requires the native administrator')
    if (not isinstance(owner, dict) or set(owner) != {'schema', 'token', 'operation', 'machine', 'boot', 'uid', 'host_id'}
            or owner['schema'] != 1 or owner['host_id'] != 'gentoo' or type(owner['uid']) is not int or owner['uid'] <= 0
            or not isinstance(owner['operation'], str) or re.fullmatch(r'[A-Za-z0-9-]{1,100}', owner['operation']) is None):
        raise ValueError('invalid Gentoo configuration owner')

    def protected(path, directory=False):
        path = Path(path)
        for item in (path, *path.parents):
            info = item.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
                raise ValueError('Gentoo configuration path is not administrator controlled')
        info = path.stat()
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise ValueError('Gentoo configuration path has an unsafe type or hard link')
        return path

    def check_owner():
        root = protected('/var/db/lurker-lab/active', True)
        if (json.loads(protected(root/'owner.json').read_bytes()) != owner
                or protected(root/'token').read_text().strip() != owner['token']
                or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != owner['boot']):
            raise ValueError('Gentoo configuration does not own the current machine lock')

    def read(path):
        if not os.path.lexists(path):
            return None
        protected(path)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16384:
                raise ValueError('Gentoo configuration exceeds its file bound')
            data = os.read(descriptor, 16385)
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            if len(data) != info.st_size or any(getattr(os.fstat(descriptor), key) != getattr(info, key) for key in fields):
                raise ValueError('Gentoo configuration changed during observation')
            return data
        finally:
            os.close(descriptor)

    def publish(path, data, previous=None):
        protected(path.parent, True)
        descriptor, temporary = tempfile.mkstemp(prefix='.lurker-lab-', dir=path.parent)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(data)
                os.fchmod(stream.fileno(), 0o644 if path.name == 'zz-lurker-lab' else 0o600)
                stream.flush()
                os.fsync(stream.fileno())
            check_owner()
            if previous is None:
                os.link(temporary, path)
            else:
                if read(path) != previous:
                    raise ValueError('Gentoo configuration changed before publication')
                os.replace(temporary, path)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            Path(temporary).unlink(missing_ok=True)

    check_owner()
    protected('/etc/portage', True)
    directory = Path('/etc/portage/package.use')
    existed = os.path.lexists(directory)
    if existed:
        protected(directory, True)
    target = directory/'zz-lurker-lab'
    original = read(target) if existed else None
    if original not in (None, PREVIOUS, CONTENT):
        raise ValueError('preserve the conflicting managed Gentoo USE file; reconcile it before setup')
    digest = hashlib.sha256(CONTENT).hexdigest()
    state = {'path': str(target), 'expected_sha256': digest, 'ready': original == CONTENT,
             'before_sha256': hashlib.sha256(original).hexdigest() if original is not None else None,
             'directory_existed': existed, 'changed': False}
    records = Path('/var/db/lurker-lab/gentoo-use')
    record_path = records/(owner['operation']+'.json')
    saved = None
    if os.path.lexists(records):
        protected(records, True)
        raw = read(record_path)
        if raw is not None:
            saved = json.loads(raw)
            if saved['owner'] != owner or saved['state']['expected_sha256'] != digest:
                raise ValueError('Gentoo USE checkpoint differs from the frozen operation')
            state.update(before_sha256=saved['state']['before_sha256'],
                         directory_existed=saved['state']['directory_existed'])
    if action == 'apply':
        if not records.exists():
            protected(records.parent, True)
            records.mkdir(mode=0o700)
        if saved is None:
            publish(record_path, (json.dumps({'schema': 1, 'owner': owner, 'state': state}, sort_keys=True)+'\n').encode())
        if original != CONTENT:
            check_owner()
            if not existed:
                directory.mkdir(mode=0o755)
            publish(target, CONTENT, original)
        state['ready'] = read(target) == CONTENT
        state['changed'] = state['before_sha256'] != digest
    check_owner()
    return state


PROGRAM = '\n'.join(('CONTENT = '+repr(CONTENT), 'PREVIOUS = '+repr(PREVIOUS), inspect.getsource(configure),
                     'import json,sys', 'print(json.dumps(configure(sys.argv[1], json.loads(sys.argv[2]))))'))


def prepare(identity, journal, *, apply, owner):
    python = '/usr/bin/python3'
    trusted_path(python)
    path = Path(journal)/'gentoo-use.json'
    step = {'id': 'gentoo-use', 'owner': 'root', 'requested_sha256': hashlib.sha256(CONTENT).hexdigest(),
            'status': 'started'}
    atomic_json(path, step)
    result = command([identity.sudo, '-n', python, '-I', '-S', '-B', '-c', PROGRAM,
                      'apply' if apply else 'inspect', json.dumps(owner, sort_keys=True)])
    state = json.loads(result.stdout)
    step.update(status='ready' if state['ready'] else 'blocked', observed=state)
    atomic_json(path, step)
    return ([step] if state['changed'] else []), state
