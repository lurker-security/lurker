"""Copy inventoried app data without following user-controlled directory links."""

from .macos_tree import validate_app_files


def copy_app_files(source, destination, expected, login_uid):
    # Embedded with validate_app_files in the fixed administrator program.
    import hashlib
    import os
    from pathlib import PurePosixPath
    import stat

    validate_app_files(expected)
    if type(login_uid) is not int or login_uid <= 0:
        raise ValueError('app copy requires its nonroot source owner')
    directories = {str(parent) for name in expected for parent in PurePosixPath(name).parents if str(parent) != '.'}
    directories.update(name for name, record in expected.items() if record == {'directory': True})
    ordered = sorted(directories, key=lambda value: (value.count('/'), value))
    incoming, outgoing, identities = {}, {}, {}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def stable(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def user_directory(descriptor):
        info = os.fstat(descriptor)
        if info.st_uid != login_uid or info.st_mode & 0o7022:
            raise ValueError('source app directory has a different owner or unsafe permissions')
        return stable(info)

    try:
        incoming[''] = os.open(source, flags)
        identities[''] = user_directory(incoming[''])
        os.mkdir(destination, 0o700)
        outgoing[''] = os.open(destination, flags)
        for name in ordered:
            parent, _, leaf = name.rpartition('/')
            incoming[name] = os.open(leaf, flags, dir_fd=incoming[parent])
            identities[name] = user_directory(incoming[name])
            os.mkdir(leaf, 0o700, dir_fd=outgoing[parent])
            outgoing[name] = os.open(leaf, flags, dir_fd=outgoing[parent])
        # Require the complete source inventory, including empty directories.
        for name, descriptor in incoming.items():
            prefix = name + '/' if name else ''
            children = {path[len(prefix):] for path in set(expected) | directories
                        if path.startswith(prefix) and '/' not in path[len(prefix):] and path != name}
            if set(os.listdir(descriptor)) != children:
                raise ValueError('source app has unexpected or missing entries')
        for name, record in sorted(expected.items()):
            if record == {'directory': True}:
                continue
            parent, _, leaf = name.rpartition('/')
            info = os.stat(leaf, dir_fd=incoming[parent], follow_symlinks=False)
            if info.st_uid != login_uid or info.st_nlink != 1:
                raise ValueError('source app file has a different owner or multiple links')
            if 'symlink' in record:
                if not stat.S_ISLNK(info.st_mode) or os.readlink(leaf, dir_fd=incoming[parent]) != record['symlink']:
                    raise ValueError('source app link changed before protected copying')
                os.symlink(record['symlink'], leaf, dir_fd=outgoing[parent])
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size != record['bytes'] or stat.S_IMODE(info.st_mode) != record['mode']:
                raise ValueError('source app regular file changed before protected copying')
            with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=incoming[parent]), 'rb') as original:
                if stable(os.fstat(original.fileno())) != stable(info):
                    raise ValueError('source app file was replaced while opening')
                descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=outgoing[parent])
                actual, total = hashlib.sha256(), 0
                with os.fdopen(descriptor, 'wb') as protected:
                    for chunk in iter(lambda: original.read(1024 * 1024), b''):
                        total += len(chunk)
                        if total > record['bytes']:
                            raise ValueError('source app file grew during copying')
                        actual.update(chunk)
                        protected.write(chunk)
                    if total != record['bytes'] or actual.hexdigest() != record['sha256']:
                        raise ValueError('source app file differs from its inventoried bytes')
                    if stable(os.fstat(original.fileno())) != stable(info):
                        raise ValueError('source app file changed during copying')
                    protected.flush()
                    os.fchmod(protected.fileno(), record['mode'])
                    os.fsync(protected.fileno())
        for name, descriptor in incoming.items():
            if stable(os.fstat(descriptor)) != identities[name]:
                raise ValueError('source app directory changed during protected copying')
        for name in reversed(['', *ordered]):
            os.fchmod(outgoing[name], 0o755)
            os.fsync(outgoing[name])
    finally:
        for descriptor in [*incoming.values(), *outgoing.values()]:
            os.close(descriptor)
