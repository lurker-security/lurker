"""Frozen optional-file-backend discovery paths for isolated E11 configurations."""

import os
import posixpath
import sys


GPG_DIRECTORIES = ('/opt/homebrew/bin', '/usr/pkg/bin', '/usr/local/bin', '/usr/bin')
OPENSSL_FALLBACKS = ('/usr/local/bin/eopenssl', '/usr/local/bin/eopenssl40', '/usr/local/bin/eopenssl35',
                     '/opt/homebrew/opt/openssl/bin/openssl', '/usr/local/opt/openssl/bin/openssl',
                     '/opt/homebrew/opt/openssl@4/bin/openssl',
                     '/usr/local/opt/openssl@4/bin/openssl', '/opt/homebrew/opt/openssl@3/bin/openssl',
                     '/usr/local/opt/openssl@3/bin/openssl', '/usr/local/bin/openssl',
                     '/usr/pkg/bin/openssl', '/usr/bin/openssl')


def absolute_path(value):
    if (not isinstance(value, str) or not value.startswith('/') or value.startswith('//')
            or len(value.encode('utf-8')) > 4096 or value != posixpath.normpath(value)
            or any(ord(character) < 33 or ord(character) == 127 for character in value)):
        raise ValueError('isolation path must be a bounded canonical absolute name')
    return value


def discovery_candidates(backend, search_path, *, listing=None):
    if backend not in {'gnupg', 'openssl'} or not isinstance(search_path, str) or len(search_path) > 32768:
        raise ValueError('unknown file dependency or invalid isolated search path')
    directories = search_path.split(':')
    if len(directories) > 256:
        raise ValueError('isolated search path exceeds its directory bound')
    # The product ignores empty and relative PATH entries. E11 forbids absolute
    # names with dot components rather than changing their symlink semantics.
    directories = [absolute_path(value) for value in directories if value.startswith('/')]
    if backend == 'gnupg':
        paths = [posixpath.join(directory, name) for directory in directories + list(GPG_DIRECTORIES) for name in ('gpg', 'gpg2')]
    else:
        paths = [posixpath.join(directory, 'openssl') for directory in directories] + list(OPENSSL_FALLBACKS)
        # Mac isolation uses the native paths. Guest isolation uses only the
        # frozen manifest or directory descriptors below the private root.
        if listing is None and sys.platform == 'darwin':
            listing = os.listdir
        if listing is not None:
            for root, prefix, suffix in (('/usr/local/bin', 'eopenssl', ''),
                                         ('/opt/homebrew/opt', 'openssl@', '/bin/openssl'),
                                         ('/usr/local/opt', 'openssl@', '/bin/openssl')):
                try:
                    entries = listing(root)
                except FileNotFoundError:
                    continue
                for entry in sorted(entries):
                    if not entry.startswith(prefix):
                        continue
                    version = entry[len(prefix):].split('.')
                    if all(part.isascii() and part.isdecimal() and int(part) <= 0xffffffff for part in version):
                        paths.append(root + '/' + entry + suffix)
    return list(dict.fromkeys(paths))


def runtime_candidates(backend, search_path, paths):
    def listing(directory):
        prefix = directory + '/'
        return {path[len(prefix):].split('/', 1)[0] for path in paths if path.startswith(prefix)}
    return discovery_candidates(backend, search_path, listing=listing)


def absent_candidates(root, backend, search_path):
    """Inspect every frozen candidate without treating a dangling link as absent."""
    from contextlib import contextmanager
    from pathlib import Path
    import stat
    import errno
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.resolve(strict=True) != root:
        raise ValueError('dependency inspection requires a canonical isolated root')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK

    @contextmanager
    def directory(path):
        current = os.dup(root_fd)
        try:
            for name in path.parts[1:]:
                try:
                    child = os.open(name, flags, dir_fd=current)
                except FileNotFoundError:
                    yield None
                    return
                except OSError as error:
                    if error.errno in {errno.ELOOP, errno.ENOTDIR, errno.EMLINK, getattr(errno, 'EFTYPE', -1)}:
                        raise ValueError('dependency inspection found a non-directory ancestor') from None
                    raise
                os.close(current)
                current = child
            yield current
        finally:
            os.close(current)

    def listing(path):
        with directory(Path(path)) as descriptor:
            return [] if descriptor is None else os.listdir(descriptor)

    present = []
    root_fd = os.open(root, flags)
    try:
        if (os.fstat(root_fd).st_dev, os.fstat(root_fd).st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('dependency inspection root changed')
        paths = discovery_candidates(backend, search_path, listing=listing)
        for path in paths:
            with directory(Path(path).parent) as descriptor:
                if descriptor is not None:
                    try:
                        os.stat(Path(path).name, dir_fd=descriptor, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    present.append(path)
    finally:
        os.close(root_fd)
    return {'schema': 1, 'backend': backend, 'search_path': search_path, 'candidates': paths,
            'present': present, 'absent': len(present) == 0}
