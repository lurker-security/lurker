"""Read DragonFly vnode bindings through the native descriptor."""


def decode_dragonfly_vnode(packet, expected_unit, source, identity, *, retired_alias=None):
    import os
    import struct

    # DragonFly sys/vnioctl.h defines vn_user with a 1024-byte pathname,
    # a device union and an inode union. The unused bytes are opaque.
    unit, description, device, inode = struct.unpack('@i1024s4xI4xQ', packet)
    path, terminator, _ = description.partition(b'\0')
    paths = (os.fsencode(source),) if retired_alias is None else (os.fsencode(source), os.fsencode(retired_alias))
    if (unit != expected_unit or not terminator or path not in paths
            or (device, inode) != (identity['device'], identity['inode'])):
        raise ValueError('DragonFly vnode does not hold the original regular file')
    return {'unit': unit, 'source': source, 'device': device, 'inode': inode}


def read_dragonfly_vnode(vnode):
    import fcntl
    import os
    import platform
    import re
    import stat
    import struct

    name = re.fullmatch(r'/dev/vn(0|[1-9][0-9]{0,7})', vnode)
    if (platform.system() != 'DragonFly' or platform.machine() != 'x86_64' or os.geteuid() != 0
            or name is None):
        raise ValueError('DragonFly vnode identity requires its native administrator and unit')

    def node_binding(info):
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
            raise ValueError('DragonFly vnode is not an administrator-owned character device')
        return info.st_dev, info.st_ino, info.st_rdev

    original = node_binding(os.lstat(vnode))
    descriptor = os.open(vnode, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        packet = bytearray(struct.calcsize('@i1024s4xI4xQ'))
        struct.pack_into('@i', packet, 0, -1)
        # VNIOCGET is _IOWR('F', 6, struct vn_user). Unit -1 binds the
        # query to the held vnode descriptor.
        command = 0xc0000000 | (len(packet) << 16) | (ord('F') << 8) | 6
        if node_binding(os.fstat(descriptor)) != original or fcntl.ioctl(descriptor, command, packet, True) != 0:
            raise ValueError('DragonFly vnode descriptor observation failed')
        unit = struct.unpack_from('@i', packet)[0]
        if unit != int(name[1]) or node_binding(os.fstat(descriptor)) != original or node_binding(os.lstat(vnode)) != original:
            raise ValueError('DragonFly vnode changed during observation')
        return unit, original[2], packet
    finally:
        os.close(descriptor)


def dragonfly_vnode_identity(vnode, source, *, allow_retired_duplicate=False):
    import os
    from pathlib import Path
    import stat

    path = Path(source)
    if not path.is_absolute() or path != path.resolve(strict=True):
        raise ValueError('DragonFly vnode requires its original canonical source path')

    def file_binding(info):
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('DragonFly vnode source must be a single-link regular file')
        return {'device': info.st_dev, 'inode': info.st_ino}

    identity = file_binding(path.lstat())
    # DragonFly can retain the discarded hard-link name in its vnode cache.
    # This exception applies only to the suite's original protected image.
    alias = path.with_name('duplicate-source') if allow_retired_duplicate and path.name == 'image' else None
    retired_alias = alias if alias is not None and not os.path.lexists(alias) else None
    unit, rdev, packet = read_dragonfly_vnode(vnode)
    observed = decode_dragonfly_vnode(packet, unit, str(path), identity,
                                      retired_alias=None if retired_alias is None else str(retired_alias))
    if file_binding(path.lstat()) != identity:
        raise ValueError('DragonFly vnode backing file changed during observation')
    if retired_alias is not None and os.path.lexists(retired_alias):
        raise ValueError('DragonFly retired duplicate appeared during observation')
    return observed | {'path': vnode, 'rdev': rdev}
