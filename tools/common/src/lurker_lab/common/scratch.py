"""Shared parent for private, per-operation temporary directories."""

import os
from pathlib import Path
import stat


def scratch_root(*, create_mode=0o1777):
    parent = Path("/tmp/lurker")
    try:
        parent.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        parent.chmod(create_mode)
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
        raise ValueError("Unsafe temporary directory")
    return parent.resolve(strict=True)
