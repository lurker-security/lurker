"""Keep native test temporary paths short enough for Unix socket addresses."""

import os
from pathlib import Path
import stat
import tempfile


def prepare_temporary():
    path = Path(tempfile.mkdtemp(prefix="ll-", dir="/var/tmp"))
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("native temporary directory ownership is unavailable")
    return {"schema": 1, "path": str(path), "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid}
