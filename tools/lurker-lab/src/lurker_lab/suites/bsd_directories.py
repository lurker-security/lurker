"""Retire only empty private directories with their recorded native identities."""


def retire_private_directories(directories, prefix, protected):
    import os
    from pathlib import Path
    import stat
    if prefix not in {'usr/local', 'usr/pkg'} or not isinstance(directories, dict) or len(directories) > 250000:
        raise ValueError('BSD private directory retirement has an invalid scope or inventory')
    roots = {prefix+'/libexec/lurker', prefix+'/share/lurker'}
    for value, record in directories.items():
        path = Path(value)
        if (str(path) != value or '..' in path.parts
                or not (value in roots or any(value.startswith(root+'/') for root in roots))
                or not isinstance(record, dict) or set(record) != {'device', 'inode', 'mode'}
                or type(record['device']) is not int or record['device'] < 0
                or type(record['inode']) is not int or record['inode'] <= 0
                or type(record['mode']) is not int or record['mode'] != 0o755):
            raise ValueError('BSD directory retirement leaves its bound private roots or lacks an identity')
    removed, absent = [], []
    for value in sorted(directories, key=lambda name: (name.count('/'), name), reverse=True):
        path, expected = Path('/'+value), directories[value]
        if not os.path.lexists(path):
            absent.append(value)
            continue
        info = protected(path, True).stat()
        if {'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode)} != expected:
            raise ValueError('BSD private directory identity changed before retirement')
        path.rmdir()
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        removed.append(value)
    return {'schema': 1, 'removed': removed, 'absent': absent}
