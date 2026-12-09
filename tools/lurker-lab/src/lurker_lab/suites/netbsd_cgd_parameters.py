"""Identify the recovery sidecar for a NetBSD CGD file fixture."""

import base64
import hashlib
import os
import re
import stat


CGD_PARAMETERS = re.compile(
    rb"algorithm aes-xts;\n"
    rb"iv-method encblkno1;\n"
    rb"keylength 512;\n"
    rb"verify_method (ffs|disklabel);\n"
    rb"keygen argon2id \{\n"
    rb" iterations 3;\n"
    rb" memory 262144;\n"
    rb" parallelism 2;\n"
    rb" version 19;\n"
    rb" salt ([A-Za-z0-9+/]{27}=);\n"
    rb"\};\n"
)


def cgd_parameters(data, *, verification="ffs"):
    """Validate the planned verifier and record the profile of the exact bytes."""
    match = CGD_PARAMETERS.fullmatch(data)
    if match is None or match[1].decode("ascii") != verification:
        raise ValueError("CGD sidecar differs from the planned NetBSD recovery profile")
    encoded = match[2]
    salt = base64.b64decode(encoded, validate=True)
    if salt[:4] != (128).to_bytes(4, "big") or base64.b64encode(salt) != encoded:
        raise ValueError("CGD sidecar salt is not a canonical 128-bit field")
    return {"backend": "cgd", "cipher": "aes-xts", "key_bits": 512, "iv_method": "encblkno1",
            "verification": verification, "kdf": "argon2id", "kdf_version": 19, "iterations": 3,
            "memory_kib": 262144, "parallelism": 2, "salt_bits": 128,
            "sha256": hashlib.sha256(data).hexdigest()}


def read_cgd_sidecar(directory, source_name, uid, gid, *, verification="ffs"):
    """Bind the profile to a caller-owned sidecar in an open source directory."""
    if (not isinstance(source_name, str) or source_name in {"", ".", ".."}
            or "/" in source_name or type(uid) is not int or uid <= 0 or type(gid) is not int or gid < 0):
        raise ValueError("CGD fixture requires its original caller and a source leaf name")
    leaf = source_name + ".cgdparams"

    def signature(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    descriptor = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(descriptor)
        if (before.st_mode != (stat.S_IFREG | 0o600) or before.st_nlink != 1
                or before.st_uid != uid or before.st_gid != gid or not 0 < before.st_size <= 4096):
            raise ValueError("CGD sidecar is not a bounded private file of the fixture owner")
        data = stream.read(4097)
        if (len(data) != before.st_size or signature(os.fstat(descriptor)) != signature(before)
                or signature(os.stat(leaf, dir_fd=directory, follow_symlinks=False)) != signature(before)):
            raise ValueError("CGD sidecar changed during inspection")
    return {"device": before.st_dev, "inode": before.st_ino, "uid": before.st_uid, "gid": before.st_gid,
            "mode": before.st_mode, "size": before.st_size, "profile": cgd_parameters(data, verification=verification)}
