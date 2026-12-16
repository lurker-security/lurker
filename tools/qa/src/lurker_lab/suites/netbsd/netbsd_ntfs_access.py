"""Observe NetBSD CGD/NTFS ownership, mode and named ACL behavior."""

import ctypes
import errno
import os
import platform
import pwd
import stat

from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.payload_files import PayloadDirectory


def named_acl_result(descriptor, uid):
    """Attempt a valid POSIX.1e access ACL on the held native file."""
    libc = ctypes.CDLL(None, use_errno=True)
    from_text = libc.acl_from_text
    validate = libc.acl_valid
    set_acl = libc.acl_set_fd_np
    release = libc.acl_free
    from_text.argtypes, from_text.restype = [ctypes.c_char_p], ctypes.c_void_p
    validate.argtypes, validate.restype = [ctypes.c_void_p], ctypes.c_int
    set_acl.argtypes, set_acl.restype = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int], ctypes.c_int
    release.argtypes, release.restype = [ctypes.c_void_p], ctypes.c_int
    acl = from_text(f"user::rwx\nuser:{uid}:rwx\ngroup::---\nmask::rwx\nother::---\n".encode("ascii"))
    if not acl:
        raise ValueError("NetBSD could not construct the named test ACL")
    try:
        if validate(acl) != 0:
            raise ValueError("NetBSD rejected the test ACL before the file operation")
        # NetBSD <sys/acl.h> defines ACL_TYPE_ACCESS as 0x00000002.
        ctypes.set_errno(0)
        result = set_acl(descriptor, acl, 0x00000002)
        if result not in {0, -1} or (result == -1 and ctypes.get_errno() == 0):
            raise ValueError("NetBSD returned an invalid named ACL observation")
        return None if result == 0 else ctypes.get_errno()
    finally:
        release(acl)


def ntfs_access(guard, uid, gid):
    if not isinstance(guard, MountGuard) or platform.system() != "NetBSD":
        raise ValueError("NTFS access observation requires the assigned NetBSD mount")
    mount = guard.check(writable=True)
    if mount["filesystem"] != "puffs|perfuse|fuseblk" or mount["mountpoint"] == "/":
        raise ValueError("NTFS access observation requires a writable perfuse mount")
    other = pwd.getpwnam("nobody").pw_uid
    if other <= 0 or other == uid or os.geteuid() != uid or os.getegid() != gid:
        raise ValueError("NTFS access requires the case owner and a different named ACL user")

    def identity(descriptor):
        guard.check_descriptor(descriptor, writable=True)
        info = os.fstat(descriptor)
        return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid, "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode)}

    data = b"Lurker NetBSD NTFS access fixture\n"
    with PayloadDirectory(guard, create=True) as payloads:
        name = "ntfs-access.txt"
        payloads.create(name, data)
        descriptor, _ = payloads._open_regular(name, os.O_RDWR)
        try:
            before = identity(descriptor)
            chmod_error = None
            try:
                os.fchmod(descriptor, 0o777)
            except OSError as error:
                if error.errno not in {errno.EPERM, errno.EACCES, errno.EOPNOTSUPP}:
                    raise
                chmod_error = error.errno
            after_chmod = identity(descriptor)
            acl_error = named_acl_result(descriptor, other)
            after_acl = identity(descriptor)
        finally:
            os.close(descriptor)
        observed, record = payloads.read(name)
    if observed != data:
        raise ValueError("NTFS permission tests changed the fixed file content")
    return {"before": before, "after_chmod": after_chmod, "after_acl": after_acl,
            "fixed_owner_mode": before == after_chmod == after_acl and
                                (before["uid"], before["gid"], before["mode"]) == (uid, gid, 0o700),
            "acl_unsupported": acl_error == errno.EOPNOTSUPP, "chmod_errno": chmod_error, "acl_errno": acl_error,
            "named_acl_uid": other, "sha256": record["sha256"]}
