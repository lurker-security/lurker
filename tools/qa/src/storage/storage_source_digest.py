"""Hash an admitted regular storage image through its held source directory."""

import hashlib
import os

from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.file_crypto.file_objects import identity as file_identity


VERACRYPT_FILE_BYTES = 512 * 1024**2
VERACRYPT_HEADER_REGION = 128 * 1024


def storage_fixture_image_hash(directory, expected, *, name="image"):
    if name not in {"image", "peer"}:
        raise ValueError("Storage image hash requires a fixed fixture filename")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    descriptor = os.open(name, flags, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as image:
        before = os.fstat(descriptor)
        if storage_source_record(before) != expected:
            raise ValueError("original storage image identity changed before hashing")
        digest = hashlib.file_digest(image, "sha256").hexdigest()
        after = os.fstat(descriptor)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if any(storage_source_record(info) != expected or
               (info.st_mtime_ns, info.st_ctime_ns) != (before.st_mtime_ns, before.st_ctime_ns)
               for info in (after, current)):
            raise ValueError("original storage image changed while its bytes were verified")
    return digest


def read_veracrypt_header_regions(path, original):
    """Read the original file's two reserved header regions."""
    if original['bytes'] != VERACRYPT_FILE_BYTES:
        raise ValueError('VeraCrypt headers require the original 512 MiB image')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    descriptor = os.open(path, flags)
    try:
        if file_identity(os.fstat(descriptor)) != original:
            raise ValueError('VeraCrypt image changed before the bounded header read')
        region = VERACRYPT_HEADER_REGION
        parts = {'primary': os.pread(descriptor, region, 0), 'backup': os.pread(descriptor, region, VERACRYPT_FILE_BYTES - region)}
        if (any(len(part) != region for part in parts.values()) or file_identity(os.fstat(descriptor)) != original
                or file_identity(path.lstat()) != original):
            raise ValueError('VeraCrypt header regions changed during their read')
        return parts
    finally:
        os.close(descriptor)


def veracrypt_header_digests(path, original):
    """Verify the header regions without publishing their bytes."""
    return {name: hashlib.sha256(value).hexdigest()
            for name, value in read_veracrypt_header_regions(path, original).items()}
