"""Observe ordinary NetBSD CryFS I/O and its shared-writable mapping limit."""

import errno
import mmap
import os
import platform

from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.payload_files import PayloadDirectory


def cryfs_mount_matches(mount, vault, *, readonly=False):
    # The pinned CryFS passes fsname=cryfs@<vault>. NetBSD prefixes puffs|,
    # replaces non-printable name bytes and exposes a 32-byte native type field.
    label = (b"puffs|cryfs@" + os.fsencode(vault))[:31]
    label = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in label)
    return (os.path.isabs(vault) and mount.get("filesystem") == label
            and mount.get("source") == "/dev/puffs" and mount.get("readonly") is readonly)


def netbsd_cryfs_mapping(guard, vault):
    if not isinstance(guard, MountGuard) or platform.system() != "NetBSD":
        raise ValueError("CryFS mapping test requires its admitted NetBSD filesystem")
    mount = guard.check(writable=True)
    if mount["mountpoint"] == "/" or not cryfs_mount_matches(mount, vault):
        raise ValueError("CryFS mapping test requires an assigned writable puffs mount")
    original = (b"Lurker NetBSD CryFS ordinary I/O\n" * mmap.PAGESIZE)[:mmap.PAGESIZE]
    updated = b"verified private append\n"
    with PayloadDirectory(guard, create=True) as directory:
        name = "shared-write-mapping.bin"
        initial = directory.create(name, original)
        descriptor, _ = directory._open_regular(name, os.O_RDWR)
        try:
            try:
                mapping = mmap.mmap(descriptor, mmap.PAGESIZE, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            except OSError as error:
                if error.errno != errno.EOPNOTSUPP:
                    raise
                mapping_unsupported = True
            else:
                mapping.close()
                mapping_unsupported = False
            guard.check_descriptor(descriptor, writable=True)
        finally:
            os.close(descriptor)
        observed, unchanged = directory.read(name)
        if observed != original or initial["sha256"] != unchanged["sha256"]:
            raise ValueError("The CryFS mapping request changed original file bytes")
        directory.append(name, updated, unchanged)
        observed, final = directory.read(name)
        if observed != original + updated:
            raise ValueError("Ordinary CryFS writes or reads changed after the mapping request")
    return {"ordinary_io": True, "shared_writable_mapping_unsupported": mapping_unsupported,
            "errno": errno.EOPNOTSUPP if mapping_unsupported else None,
            "bytes": final["bytes"], "sha256": final["sha256"], "wal_credit": False}
