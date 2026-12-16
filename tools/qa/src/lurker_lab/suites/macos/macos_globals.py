"""Fingerprint existing global installations without following bundle links."""


def global_installation(home):
    # This read-only function is embedded in the fixed administrator program.
    import hashlib
    import os
    from pathlib import Path
    import stat

    home = Path(home)
    if not home.is_absolute() or home == Path('/') or len(str(home)) > 4096:
        raise ValueError('native Mac installation snapshot requires a complete login home')
    paths = [Path('/Applications/Lurker.app'), home / 'Applications/Lurker.app']
    for prefix in (Path('/usr/local/bin'), Path('/opt/homebrew/bin'), home / '.local/bin'):
        paths.extend(prefix / name for name in ('lurker', 'lurker-helper', 'lurker-desktop'))
    count, total = 0, 0

    def identity(info):
        return {'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode), 'device': info.st_dev,
                'inode': info.st_ino, 'links': info.st_nlink, 'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}

    def node(parent, leaf):
        nonlocal count, total
        count += 1
        if count > 250000:
            raise ValueError('existing Mac installation exceeds its snapshot file limit')
        info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        record = identity(info)
        if stat.S_ISLNK(info.st_mode):
            return dict(record, kind='symlink', target=os.readlink(leaf, dir_fd=parent))
        if stat.S_ISDIR(info.st_mode):
            descriptor = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                if identity(os.fstat(descriptor)) != record:
                    raise ValueError('existing Mac app directory changed before opening')
                entries = {name: node(descriptor, name) for name in sorted(os.listdir(descriptor))}
                if identity(os.fstat(descriptor)) != record:
                    raise ValueError('existing Mac app directory changed during its snapshot')
                return dict(record, kind='directory', entries=entries)
            finally:
                os.close(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= 1024**3:
            raise ValueError('existing Mac installation has a special or oversized file')
        total += info.st_size
        if total > 8 * 1024**3:
            raise ValueError('existing Mac installation exceeds its snapshot byte limit')
        with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent), 'rb') as incoming:
            if identity(os.fstat(incoming.fileno())) != record:
                raise ValueError('existing Mac executable changed before opening')
            digest = hashlib.sha256()
            for chunk in iter(lambda: incoming.read(1024 * 1024), b''):
                digest.update(chunk)
            after = os.fstat(incoming.fileno())
            if identity(after) != record or after.st_size != info.st_size:
                raise ValueError('existing Mac executable changed during its snapshot')
        return dict(record, kind='file', sha256=digest.hexdigest(), bytes=info.st_size)

    result = {}
    for path in paths:
        try:
            # Pin the parent for the read. Links within an existing bundle are
            # recorded as data; the observer never traverses those links.
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            result[str(path)] = {'kind': 'absent'}
            continue
        try:
            try:
                os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                result[str(path)] = {'kind': 'absent'}
            else:
                result[str(path)] = node(descriptor, path.name)
        finally:
            os.close(descriptor)
    return {'schema': 1, 'paths': result}
