"""Serialize publication under an owner-only operation directory."""

from contextlib import contextmanager
import fcntl
import os
import stat

from lurker_build.common.source import private_directory


@contextmanager
def collection_lock(root, *, wait=False):
    root = private_directory(root)
    descriptor = os.open(root / ".collector.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("unsafe coordinator collection lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another coordinator holds the collection lock") from error
        yield
    finally:
        os.close(descriptor)
