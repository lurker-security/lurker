"""Mount and identify a plain DragonFly FUSE backing image."""

from pathlib import Path

from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file


DRAGONFLY_PLAIN_FUSE = {
    'exfat': (('/usr/local/sbin/mkexfatfs',), '/usr/local/sbin/mount.exfat-fuse'),
    'ext4': (('/usr/local/sbin/mkfs.ext4', '-F', '-b', '4096'), '/usr/local/bin/fuse-ext2'),
    'ntfs': (('/usr/local/sbin/mkntfs', '-F', '-Q', '-s', '512'), '/usr/local/bin/ntfs-3g'),
}


def require_dragonfly_fuse_tools(case, filesystem):
    formatter, driver = DRAGONFLY_PLAIN_FUSE[filesystem]
    if filesystem == 'exfat':
        formatter = ('/usr/local/sbin/mkfs.exfat',)
    verified = {}
    try:
        for command in (formatter[0], driver):
            path, digest = administrator_file(command)
            if not Path(path).stat().st_mode & 0o111:
                raise ValueError(f'{command} is not executable')
            verified[command] = {'path': path, 'sha256': digest}
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-dragonfly-' + filesystem + '-tools', 'problem': str(error)})
    case.add_evidence('native-dragonfly-fuse-tools', verified)


def dragonfly_fuse_volume_identity(path, filesystem, image_bytes, *, round_ext4=False):
    import os
    import stat

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        held = os.fstat(descriptor)
        if (not (stat.S_ISREG(held.st_mode) or stat.S_ISCHR(held.st_mode))
                or held.st_uid != 0 or held.st_mode & 0o022):
            raise ValueError('DragonFly FUSE backing requires its private image or native vnode')
        if filesystem == 'ext4':
            identity = decode_ext4_superblock(os.pread(descriptor, 1024, 1024), image_bytes)
            extent = image_bytes // 4096 * 4096 if round_ext4 else image_bytes
            if (identity['block_bytes'], identity['filesystem_bytes'], identity['has_journal']) != (4096, extent, True):
                raise ValueError('DragonFly ext4 does not occupy the original image with a journal')
        else:
            decoder = {'exfat': decode_exfat_boot_sector, 'ntfs': decode_ntfs_boot_sector}[filesystem]
            identity = decoder(os.pread(descriptor, 512, 0), image_bytes)
            if identity['sector_bytes'] != 512 or int(identity['filesystem_id'], 16) == 0:
                raise ValueError('DragonFly FUSE backing lacks its expected volume geometry or serial')
        current = path.lstat()
        if (current.st_dev, current.st_ino, current.st_rdev) != (held.st_dev, held.st_ino, held.st_rdev):
            raise ValueError('DragonFly FUSE backing changed during volume observation')
        return identity
    finally:
        os.close(descriptor)


def verify_dragonfly_plain_fuse_label(label):
    import os
    import stat

    info = label.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or os.readlink(label) != '/dev/fuse':
        raise ValueError('DragonFly FUSE mount label differs from the original device alias')


def mount_dragonfly_plain_fuse(log, filesystem, device, target, label, options):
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
    driver = str(root_path(DRAGONFLY_PLAIN_FUSE[filesystem][1]))
    env = str(root_path('/usr/bin/env'))
    label.symlink_to('/dev/fuse')
    descriptor = os.open('/dev/fuse', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
            raise ValueError('DragonFly native FUSE mount requires the root-owned device')
        launch = [env, f'FUSE_DEV_FD={descriptor}', 'FUSE_NO_MOUNT=1', driver]
        if filesystem == 'ext4':
            launch.extend([device, str(target), '-o', 'rw+'])
        else:
            launch.extend(['-o', options, device, str(target)])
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
