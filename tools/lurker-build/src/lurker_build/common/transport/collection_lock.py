"""Serialize publication under an owner-only operation directory."""

from contextlib import contextmanager
import fcntl
import os
import stat

from lurker_build.common.source import private_directory


@contextmanager
def _descriptor(root, flags):
    descriptor = os.open(root / ".collector.lock", flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("unsafe coordinator collection lock")
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def collection_lock(root, *, wait=False):
    with _descriptor(private_directory(root), os.O_RDWR | os.O_CREAT) as descriptor:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("another coordinator holds the collection lock") from error
        yield descriptor


def collecting(root):
    """Detect the current owner without writing files or trusting saved process IDs."""
    try:
        with _descriptor(root, os.O_RDONLY) as descriptor:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
    except FileNotFoundError:
        pass
    return False
