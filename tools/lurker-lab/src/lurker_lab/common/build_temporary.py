"""Keep native test temporary paths short enough for Unix socket addresses."""

import os
from pathlib import Path
import re
import shutil
import stat
import tempfile


def prepare_temporary():
    parent = Path("/var/tmp").resolve(strict=True)
    if str(parent) not in {"/var/tmp", "/tmp", "/private/var/tmp"}:
        raise ValueError("native temporary directory parent is unsupported")
    filesystem = os.statvfs(parent).f_fsid
    path = Path(tempfile.mkdtemp(prefix="ll-", dir=parent))
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("native temporary directory ownership is unavailable")
    return {"schema": 1, "path": str(path), "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
            "filesystem": filesystem}


def retire_temporary(record, *, eligible, confirmed_reboot=False):
    if record is None:
        return {"schema": 1, "clean": True, "status": "absent"}
    if not eligible:
        return {"schema": 1, "clean": False, "status": "retained", "reason": "native-resources-retained"}
    descriptor = None
    try:
        if (record["schema"] != 1 or record["uid"] != os.getuid()
                or not re.fullmatch(r"/(?:var/|private/var/)?tmp/ll-[A-Za-z0-9_-]{8}", record["path"])):
            raise ValueError("temporary directory binding is invalid")
        descriptor = os.open(str(Path(record["path"]).parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        name = Path(record["path"]).name
        try:
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return {"schema": 1, "clean": True, "status": "absent"}
        same_device = info.st_dev == record["device"]
        if not same_device and confirmed_reboot and record.get("filesystem"):
            same_device = (info.st_dev == os.fstat(descriptor).st_dev
                           and record["filesystem"] == os.fstatvfs(descriptor).f_fsid)
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
                or not same_device or (info.st_ino, info.st_uid) != (record["inode"], record["uid"])
                or not shutil.rmtree.avoids_symlink_attacks):
            raise ValueError("temporary directory identity changed")
        shutil.rmtree(name, dir_fd=descriptor)
        try:
            os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return {"schema": 1, "clean": True, "status": "removed"}
        raise ValueError("temporary directory remains after removal")
    except (OSError, ValueError, KeyError, TypeError):
        return {"schema": 1, "clean": False, "status": "retained", "reason": "temporary-cleanup-unverified"}
    finally:
        if descriptor is not None:
            os.close(descriptor)
