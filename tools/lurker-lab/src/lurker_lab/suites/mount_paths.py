"""Open canonical directory components without following a mount-path link."""


def open_mount_directory(value, *, traverse_only=False):
    import os
    from pathlib import Path
    if not isinstance(value, str) or '\x00' in value or len(os.fsencode(value)) > 4096:
        raise ValueError('mount path is not a bounded absolute directory')
    path = Path(value)
    if not path.is_absolute() or str(path) != value or '..' in path.parts:
        raise ValueError('mount path is not a canonical absolute directory')
    access = os.O_PATH if traverse_only else os.O_RDONLY
    flags = access | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open('/', flags)
    try:
        for name in path.parts[1:]:
            child = os.open(name, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def mount_root_metadata(info):
    return {'device':info.st_dev, 'inode':info.st_ino, 'uid':info.st_uid, 'gid':info.st_gid, 'mode':info.st_mode}
