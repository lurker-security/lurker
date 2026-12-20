"""Retire duplicate Unix builder output after verified archive publication."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat


def _identity(info):
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode


def _archive_matches(parent, name, expected):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            return False
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
        return actual == expected and _identity(info) == _identity(os.stat(name, dir_fd=parent, follow_symlinks=False))


def retire_unix_staging(work, published_archive, sha256, *, eligible):
    if not eligible:
        return {"schema": 1, "clean": False, "status": "retained", "reason": "native-resources-retained"}
    descriptors = []

    def directory(path, *, parent=None, private=False):
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        descriptors.append(descriptor)
        info = os.fstat(descriptor)
        if info.st_uid != os.getuid() or info.st_mode & 0o022 or (private and stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("unverified directory owner or mode")
        return descriptor

    try:
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("invalid archive digest")
        work, published_archive = Path(work), Path(published_archive)
        if published_archive.resolve(strict=True).is_relative_to(work.resolve(strict=True)):
            raise ValueError("published archive must survive removal of the private output")
        published = directory(published_archive.parent)
        if not _archive_matches(published, published_archive.name, sha256):
            raise ValueError("published archive is unverified")
        owner = directory(work, private=True)
        alias = os.stat("staged", dir_fd=owner, follow_symlinks=False)
        container = None
        if stat.S_ISLNK(alias.st_mode):
            link = os.readlink("staged", dir_fd=owner)
            if not re.fullmatch(r"\.staged-[A-Za-z0-9_-]{8}/prefix", link) or alias.st_uid != os.getuid():
                raise ValueError("unknown publisher link")
            name = link.split("/")[0]
            container = directory(name, parent=owner, private=True)
            container_identity = _identity(os.fstat(container))
            if os.listdir(container) != ["prefix"]:
                raise ValueError("publisher container has unexpected entries")
            staging = directory("prefix", parent=container)
        elif stat.S_ISDIR(alias.st_mode):
            staging = directory("staged", parent=owner)
        else:
            raise ValueError("unknown staging output")
        if not _archive_matches(staging, "package.tar.gz", sha256):
            raise ValueError("original archive differs from the published archive")
        if (not shutil.rmtree.avoids_symlink_attacks
                or _identity(alias) != _identity(os.stat("staged", dir_fd=owner, follow_symlinks=False))
                or not _archive_matches(published, published_archive.name, sha256)):
            raise ValueError("staging ownership or publication changed")
        if container is None:
            shutil.rmtree("staged", dir_fd=owner)
        else:
            if (os.readlink("staged", dir_fd=owner) != link
                    or _identity(os.stat(name, dir_fd=owner, follow_symlinks=False)) != container_identity):
                raise ValueError("publisher container changed")
            shutil.rmtree(name, dir_fd=owner)
            os.unlink("staged", dir_fd=owner)
        if "staged" in os.listdir(owner):
            raise ValueError("staging output remains")
        return {"schema": 1, "clean": True, "status": "removed", "published_archive_sha256": sha256}
    except (OSError, ValueError, TypeError):
        return {"schema": 1, "clean": False, "status": "retained", "reason": "staging-cleanup-unverified"}
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
