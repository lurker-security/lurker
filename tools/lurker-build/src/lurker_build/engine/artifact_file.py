"""Publish one verified large artifact without replacing accepted evidence."""

import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile

from lurker_build.common.validation import digest, integer


def _metadata(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_mode, info.st_uid, info.st_gid, info.st_nlink)


def publish_artifact(source, destination, sha256, *, maximum_bytes=8 * 1024**3):
    digest(sha256)
    integer(maximum_bytes, 1)
    destination = Path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= maximum_bytes:
                raise ValueError('candidate artifact is linked, special, empty or oversized')
            descriptor, name = tempfile.mkstemp(prefix='.artifact-', dir=destination.parent)
            temporary = Path(name)
            actual, total = hashlib.sha256(), 0
            with os.fdopen(descriptor, 'wb') as outgoing:
                while chunk := incoming.read(1024 * 1024):
                    total += len(chunk)
                    if total > maximum_bytes:
                        raise ValueError('candidate artifact grew beyond its byte limit')
                    actual.update(chunk)
                    outgoing.write(chunk)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
            if _metadata(before) != _metadata(after) or total != before.st_size:
                raise ValueError('candidate artifact changed while copying its bytes')
            if actual.hexdigest() != sha256:
                raise ValueError('candidate artifact differs from its accepted digest')
            if before.st_ctime_ns != after.st_ctime_ns:
                if not sys.platform.startswith('freebsd'):
                    raise ValueError('candidate artifact changed while copying its bytes')
                # FreeBSD can update ctime after the rename. Require one stable, verified read.
                incoming.seek(0)
                verified = hashlib.file_digest(incoming, 'sha256').hexdigest()
                final = os.fstat(incoming.fileno())
                if verified != sha256 or _metadata(final) != _metadata(after) or final.st_ctime_ns != after.st_ctime_ns:
                    raise ValueError('candidate artifact changed during verification')
        # link() provides atomic no-clobber publication on the same filesystem.
        os.link(temporary, destination, follow_symlinks=False)
        temporary.unlink()
        temporary = None
        descriptor = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return {'sha256': sha256, 'bytes': total}
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
