"""Read a filesystem superblock from the admitted writable Linux mapper."""


def observe_mapper_superblock(mount, mapper, filesystem, decode, *, offset, size):
    import os
    from pathlib import Path
    import re
    import stat

    path = mapper["path"]
    # The Linux HAMMER2 port uses an anonymous superblock device. Its native
    # mount source must still identify this exact single backing mapper.
    anonymous_hammer2 = (filesystem == "hammer2"
                         and re.fullmatch(r"0:[1-9][0-9]*", mount["filesystem_device"]) is not None)
    if (os.geteuid() != 0 or re.fullmatch(r"/dev/dm-(?:0|[1-9][0-9]{0,6})", path) is None
            or mount["filesystem"] != filesystem or mount["mount_root"] != "/" or mount["readonly"] is not False
            or (not anonymous_hammer2 and mount["filesystem_device"] != mapper["device"])
            or mapper["readonly"] is not False):
        raise ValueError(f"native {filesystem} mount does not match the admitted writable mapper")
    if anonymous_hammer2:
        source = mount["source"]
        if source not in (path, f"/dev/mapper/{mapper['name']}") or Path(source).resolve(strict=True) != Path(path):
            raise ValueError("native HAMMER2 mount source does not match the admitted mapper")
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISBLK(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o002
                or before.st_rdev != mapper["block_device"]):
            raise ValueError(f"native {filesystem} mapper block identity changed")
        observed = decode(os.pread(descriptor, size, offset), mapper["bytes"])
        after = os.lstat(path)
        if (before.st_dev, before.st_ino, before.st_mode, before.st_rdev) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_rdev):
            raise ValueError(f"{filesystem} mapper was replaced during observation")
        if anonymous_hammer2 and Path(source).resolve(strict=True) != Path(path):
            raise ValueError("native HAMMER2 mount source changed during observation")
    finally:
        os.close(descriptor)
    observed["device"] = mapper["device"]
    if anonymous_hammer2:
        observed["mount"] = {name: mount[name] for name in ("mount_id", "source", "filesystem_device")}
    return observed
