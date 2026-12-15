"""Fixed native terminal, null and entropy nodes for file-only isolation."""

from .isolation_files import owned_directory


FILE_DEVICE_MODES = {'/dev/null': 0o666, '/dev/tty': 0o666, '/dev/urandom': 0o444, '/dev/random': 0o444}


def native_file_devices():
    import os
    from pathlib import Path
    import platform
    import stat

    if platform.system() not in {'Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD'}:
        raise ValueError('isolated file devices require an assigned native VM system')
    parent = Path('/dev')
    if parent.resolve(strict=True) != parent:
        raise ValueError('native device directory is not canonical')
    for path in (parent, *parent.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('native device directory has an unsafe owner or mode')
    records = []
    for name in FILE_DEVICE_MODES:
        path = Path(name).resolve(strict=True)
        aliases = {'/dev/random', '/dev/urandom'} if name in {'/dev/random', '/dev/urandom'} else {name}
        if str(path) not in aliases:
            raise ValueError('native file device resolves outside its fixed alias set')
        info = path.lstat()
        if (not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o6000
                or info.st_nlink != 1 or not 0 <= info.st_rdev < 2**64):
            raise ValueError('native file device has an invalid type, owner or identity')
        records.append({'path': name, 'canonical': str(path), 'device': info.st_dev, 'inode': info.st_ino,
                        'rdev': info.st_rdev, 'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid})
    return records


def device_tree_records(records):
    import stat

    names = {'path', 'device', 'inode', 'rdev', 'mode', 'uid', 'gid', 'links', 'source'}
    if not isinstance(records, list) or len(records) not in {0, len(FILE_DEVICE_MODES)}:
        raise ValueError('isolated device inventory is incomplete or oversized')
    result = {}
    for record in records:
        if (not isinstance(record, dict) or set(record) != names or record.get('path') not in FILE_DEVICE_MODES
                or record['path'] in result or any(type(record[name]) is not int for name in names - {'path', 'source'})
                or record['mode'] != stat.S_IFCHR | FILE_DEVICE_MODES[record['path']]
                or record['uid'] != 0 or record['gid'] != 0 or record['links'] != 1
                or record['device'] < 0 or record['inode'] <= 0 or not 0 <= record['rdev'] < 2**64):
            raise ValueError('isolated device inventory has an unauthorized node or identity')
        source = record['source']
        source_names = {'path', 'canonical', 'device', 'inode', 'rdev', 'mode', 'uid', 'gid'}
        aliases = {'/dev/random', '/dev/urandom'} if record['path'] in {'/dev/random', '/dev/urandom'} else {record['path']}
        if (not isinstance(source, dict) or set(source) != source_names or source['path'] != record['path']
                or source['canonical'] not in aliases
                or any(type(source[name]) is not int for name in source_names - {'path', 'canonical'})
                or source['rdev'] != record['rdev'] or source['uid'] != 0 or source['gid'] < 0
                or source['device'] < 0 or source['inode'] <= 0
                or not stat.S_ISCHR(source['mode']) or source['mode'] & 0o6000):
            raise ValueError('isolated device differs from its native source')
        result[record['path']] = record
    return result


def create_file_devices(root_descriptor):
    import os
    import stat

    if os.geteuid() != 0:
        raise ValueError('isolated file device creation requires the native administrator')
    root = owned_directory(root_descriptor)
    sources = native_file_devices()
    # No input can select a node, device number, destination or existing entry.
    os.mkdir('dev', mode=0o755, dir_fd=root_descriptor)
    descriptor = os.open('dev', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_descriptor)
    try:
        owned_directory(descriptor)
        os.fchmod(descriptor, 0o755)
        records = []
        for source in sources:
            name = source['path'][5:]
            os.mknod(name, stat.S_IFCHR | 0o600, source['rdev'], dir_fd=descriptor)
            os.chown(name, 0, 0, dir_fd=descriptor, follow_symlinks=False)
            os.chmod(name, FILE_DEVICE_MODES[source['path']], dir_fd=descriptor)
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if info.st_dev != root.st_dev:
                raise ValueError('isolated file device was created on a different filesystem')
            records.append({'path': source['path'], 'device': info.st_dev, 'inode': info.st_ino,
                            'rdev': info.st_rdev, 'mode': info.st_mode, 'uid': info.st_uid, 'gid': info.st_gid,
                            'links': info.st_nlink, 'source': source})
        device_tree_records(records)
        if native_file_devices() != sources:
            raise ValueError('native device identity changed during isolated node creation')
        os.fsync(descriptor)
        os.fsync(root_descriptor)
        return records
    finally:
        os.close(descriptor)
