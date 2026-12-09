"""Hash an admitted regular storage image through its held source directory."""

import hashlib
import os

from .linux_loop_identity import storage_source_record


def storage_fixture_image_hash(directory, expected):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    descriptor = os.open("image", flags, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as image:
        before = os.fstat(descriptor)
        if storage_source_record(before) != expected:
            raise ValueError("original storage image identity changed before hashing")
        digest = hashlib.file_digest(image, "sha256").hexdigest()
        after = os.fstat(descriptor)
        current = os.stat("image", dir_fd=directory, follow_symlinks=False)
        if any(storage_source_record(info) != expected or
               (info.st_mtime_ns, info.st_ctime_ns) != (before.st_mtime_ns, before.st_ctime_ns)
               for info in (after, current)):
            raise ValueError("original storage image changed while its bytes were verified")
    return digest
