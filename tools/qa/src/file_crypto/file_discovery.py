"""Frozen optional-file-backend discovery paths for isolated E11 configurations."""

import posixpath


GPG_DIRECTORIES = ('/opt/homebrew/bin', '/usr/pkg/bin', '/usr/local/bin', '/usr/bin')
OPENSSL_FALLBACKS = ('/usr/local/bin/eopenssl', '/usr/local/bin/eopenssl40', '/usr/local/bin/eopenssl35',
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


def discovery_candidates(backend, search_path):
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
    return list(dict.fromkeys(paths))


def absent_candidates(root, backend, search_path):
    """Inspect every frozen candidate without treating a dangling link as absent."""
    import os
    from pathlib import Path
    import stat
    import errno
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.resolve(strict=True) != root:
        raise ValueError('dependency inspection requires a canonical isolated root')
    paths, present = discovery_candidates(backend, search_path), []
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if (os.fstat(root_fd).st_dev, os.fstat(root_fd).st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('dependency inspection root changed')
        for path in paths:
            current, missing = os.dup(root_fd), False
            parts = path[1:].split('/')
            try:
                for name in parts[:-1]:
                    try:
                        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
                    except FileNotFoundError:
                        missing = True
                        break
                    except OSError as error:
                        if error.errno in {errno.ELOOP, errno.ENOTDIR, errno.EMLINK, getattr(errno, 'EFTYPE', -1)}:
                            raise ValueError('dependency inspection found a non-directory ancestor') from None
                        raise
                    os.close(current)
                    current = child
                if not missing:
                    try:
                        os.stat(parts[-1], dir_fd=current, follow_symlinks=False)
                        present.append(path)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(current)
    finally:
        os.close(root_fd)
    return {'schema': 1, 'backend': backend, 'search_path': search_path, 'candidates': paths,
            'present': present, 'absent': len(present) == 0}
