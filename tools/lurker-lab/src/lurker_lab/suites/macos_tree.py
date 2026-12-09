"""Observe protected app bytes with code compatible with Apple's OS Python."""


def validate_app_files(files):
    # This function is embedded in the fixed administrator program.
    import re
    from pathlib import PurePosixPath

    if not isinstance(files, dict) or not files or len(files) > 250000:
        raise ValueError('app inventory is empty or exceeds its file limit')
    total = 0
    for name, record in files.items():
        if (not isinstance(name, str) or not name.startswith('Contents/') or len(name) > 4096
                or '\\' in name or any(ord(char) < 32 for char in name)
                or str(PurePosixPath(name)) != name or any(part in {'', '.', '..'} for part in name.split('/'))
                or not isinstance(record, dict)):
            raise ValueError('app inventory contains an unsafe payload path')
        if set(record) == {'directory'} and record['directory'] is True:
            pass
        elif set(record) == {'symlink'}:
            target = record['symlink']
            if (not isinstance(target, str) or not target or target.startswith('/') or '\\' in target
                    or any(ord(char) < 32 for char in target) or len(target) > 4096):
                raise ValueError('app inventory contains an unsafe link target')
        elif (set(record) != {'sha256', 'bytes', 'mode'} or not isinstance(record['sha256'], str)
              or re.fullmatch(r'[a-f0-9]{64}', record['sha256']) is None or type(record['bytes']) is not int
              or not 0 <= record['bytes'] <= 1024**3 or type(record['mode']) is not int
              or record['mode'] not in {0o444, 0o644, 0o555, 0o755}):
            raise ValueError('app inventory contains an invalid regular file')
        else:
            total += record['bytes']
        if total > 8 * 1024**3:
            raise ValueError('app inventory exceeds its total byte limit')
        if any(str(parent) in files for parent in PurePosixPath(name).parents):
            raise ValueError('app payload member has a nondirectory ancestor')
    for name, record in files.items():
        current, seen = name, set()
        while 'symlink' in files[current]:
            if current in seen:
                raise ValueError('app inventory contains a link cycle')
            seen.add(current)
            parts = list(PurePosixPath(current).parent.parts)
            for part in files[current]['symlink'].split('/'):
                if part in {'', '.'}:
                    continue
                if part == '..':
                    if not parts:
                        raise ValueError('app link escapes its private payload')
                    parts.pop()
                else:
                    parts.append(part)
            current = '/'.join(parts)
            if current not in files:
                raise ValueError('app link has no inventoried regular target')
    for product in ('lurker', 'lurker-helper', 'lurker-desktop'):
        record = files.get('Contents/MacOS/' + product, {})
        if set(record) != {'sha256', 'bytes', 'mode'} or record['mode'] != 0o755 or record['bytes'] <= 0:
            raise ValueError('app inventory omits a regular executable product')
    return files


def open_app_directory(root_descriptor, name):
    import os

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.dup(root_descriptor)
    try:
        for leaf in name.split('/') if name else ():
            child = os.open(leaf, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def observe_app_files(root, expected):
    # No package imports or file_digest(): Apple still supplies Python 3.9.
    import hashlib
    import os
    from pathlib import PurePosixPath
    import stat

    validate_app_files(expected)
    directories = {str(parent) for name in expected for parent in PurePosixPath(name).parents if str(parent) != '.'}
    directories.update(name for name, record in expected.items() if record == {'directory': True})
    identities, missing, changed, unsafe, unexpected = {}, [], [], [], []
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_descriptor = os.open(root, flags)
    except FileNotFoundError:
        return {'schema': 1, 'bytes_match': False, 'admin_owned': False, 'expected_files': len(expected),
                'missing': sorted(expected), 'changed': [], 'unsafe': [], 'unexpected': []}
    try:
        for name in ['', *sorted(directories, key=lambda value: (value.count('/'), value))]:
            if name and name.rpartition('/')[0] not in identities:
                continue
            try:
                descriptor = open_app_directory(root_descriptor, name)
            except FileNotFoundError:
                continue
            except OSError:
                unsafe.append(name or '.')
                continue
            try:
                info = os.fstat(descriptor)
                identities[name] = (info.st_dev, info.st_ino)
                if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
                    unsafe.append(name or '.')
                for leaf in os.listdir(descriptor):
                    child = name + '/' + leaf if name else leaf
                    if child not in expected and child not in directories:
                        unexpected.append(child)
                        if len(unexpected) > 250000:
                            raise ValueError('protected app has too many unexpected entries')
            finally:
                os.close(descriptor)
        for name, record in sorted(expected.items()):
            if record == {'directory': True}:
                if name not in identities:
                    missing.append(name)
                continue
            parent, _, leaf = name.rpartition('/')
            if parent not in identities:
                missing.append(name)
                continue
            try:
                descriptor = open_app_directory(root_descriptor, parent)
            except FileNotFoundError:
                missing.append(name)
                continue
            except OSError:
                unsafe.append(parent or '.')
                missing.append(name)
                continue
            try:
                directory_info = os.fstat(descriptor)
                if (directory_info.st_dev, directory_info.st_ino) != identities[parent]:
                    raise ValueError('protected app directory changed during observation')
                info = os.stat(leaf, dir_fd=descriptor, follow_symlinks=False)
                if info.st_uid != 0 or info.st_gid != 0:
                    unsafe.append(name)
                if 'symlink' in record:
                    if not stat.S_ISLNK(info.st_mode) or info.st_nlink != 1 or os.readlink(leaf, dir_fd=descriptor) != record['symlink']:
                        changed.append(name)
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != record['bytes']:
                    changed.append(name)
                    continue
                with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor), 'rb') as stream:
                    opened = os.fstat(stream.fileno())
                    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                    if identity != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                        raise ValueError('protected app file changed before opening')
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(chunk)
                    after = os.fstat(stream.fileno())
                    if identity != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise ValueError('protected app file changed during observation')
                if stat.S_IMODE(info.st_mode) != record['mode']:
                    unsafe.append(name)
                if digest.hexdigest() != record['sha256']:
                    changed.append(name)
            except FileNotFoundError:
                missing.append(name)
            finally:
                os.close(descriptor)
        return {'schema': 1, 'bytes_match': not (missing or changed or unexpected), 'admin_owned': not unsafe,
                'expected_files': len(expected), 'missing': sorted(missing), 'changed': sorted(changed),
                'unsafe': sorted(set(unsafe)), 'unexpected': sorted(unexpected)}
    finally:
        os.close(root_descriptor)
