"""Mount and identify a plain DragonFly exFAT or NTFS test image."""

from .linux_exfat_identity import decode_exfat_boot_sector
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .native_probe import native_query
from .pkg_guard import root_path


DRAGONFLY_PLAIN_FUSE = {
    'exfat': (('/usr/local/sbin/mkexfatfs',), '/usr/local/sbin/mount.exfat-fuse'),
    'ntfs': (('/usr/local/sbin/mkntfs', '-F', '-Q', '-s', '512'), '/usr/local/bin/ntfs-3g'),
}


def dragonfly_plain_fuse_identity(path, filesystem, image_bytes):
    import os
    import stat

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        held = os.fstat(descriptor)
        if (not (stat.S_ISREG(held.st_mode) or stat.S_ISCHR(held.st_mode))
                or held.st_uid != 0 or held.st_mode & 0o022):
            raise ValueError('DragonFly FUSE backing requires its private image or native vnode')
        decoder = decode_exfat_boot_sector if filesystem == 'exfat' else decode_ntfs_boot_sector
        identity = decoder(os.pread(descriptor, 512, 0), image_bytes)
        current = path.lstat()
        if ((current.st_dev, current.st_ino, current.st_rdev) != (held.st_dev, held.st_ino, held.st_rdev)
                or identity['sector_bytes'] != 512 or int(identity['filesystem_id'], 16) == 0):
            raise ValueError('DragonFly FUSE backing changed or lacks its original volume identity')
        return identity
    finally:
        os.close(descriptor)


def verify_dragonfly_plain_fuse_label(label):
    import os
    import stat

    info = label.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or os.readlink(label) != '/dev/fuse':
        raise ValueError('DragonFly FUSE mount label differs from the original device alias')


def mount_dragonfly_plain_fuse(log, driver, device, target, label, options):
    import ctypes
    import os
    import stat

    # DragonFly <vfs/fuse/fuse_mount.h> pairs the mount source with the
    # FUSE device behind the descriptor. Unmount uses that same device.
    class FuseMount(ctypes.Structure):
        _fields_ = [('flags', ctypes.c_int), ('fd', ctypes.c_int), ('max_read', ctypes.c_int),
                    ('subtype', ctypes.c_char_p), ('source', ctypes.c_char_p)]

    if ctypes.sizeof(FuseMount) != 32 or any(len(os.fsencode(path)) >= 80 for path in (label, target)):
        raise ValueError('DragonFly native FUSE mount parameters exceed the supported layout')
    root_path(driver)
    env = str(root_path('/usr/bin/env'))
    label.symlink_to('/dev/fuse')
    descriptor = os.open('/dev/fuse', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
            raise ValueError('DragonFly native FUSE mount requires the root-owned device')
        launch = [env, f'FUSE_DEV_FD={descriptor}', 'FUSE_NO_MOUNT=1', driver, '-o', options, device, str(target)]
        result = native_query(log, 'fuse-driver', launch, timeout=45, limit=1024**2, pass_fds=(descriptor,))
        if result['exit'] != 0 or result['stderr']['bytes']:
            raise ValueError('DragonFly FUSE driver failed to start on the assigned descriptor')
        verify_dragonfly_plain_fuse_label(label)
        mount = ctypes.CDLL(None, use_errno=True).mount
        mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(FuseMount))
        mount.restype = ctypes.c_int
        arguments = FuseMount(0x01 | 0x02, descriptor, 0, None, os.fsencode(label))
        if mount(b'fuse', os.fsencode(target), 0x04 | 0x08 | 0x10, ctypes.byref(arguments)) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    finally:
        os.close(descriptor)
