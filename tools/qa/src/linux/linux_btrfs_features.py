"""Observe optional filesystem features on the original V01 Linux mount."""

from contextlib import ExitStack, contextmanager
import errno
import fcntl
import os
import struct

from .linux_state import linux_mount_type
from .linux_hammer2_identity import hammer2_mount_matches
from .linux_ntfs_identity import NTFS_MOUNTS

FICLONE = 0x40049409
UNSUPPORTED = {errno.ENOTTY, errno.ENOSYS, errno.EOPNOTSUPP}
ACL = "system.posix_acl_access"


@contextmanager
def probe_file(guard, name):
    guard.check(writable=True)
    root = guard.descriptor
    descriptor = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=root)
    try:
        guard.check_descriptor(descriptor, writable=True)
        if not os.path.samestat(os.fstat(descriptor), os.stat(name, dir_fd=root, follow_symlinks=False)):
            raise ValueError("Filesystem feature probe lost its original file identity")
        yield descriptor
    finally:
        try:
            guard.check(writable=True)
            if not os.path.samestat(os.fstat(descriptor), os.stat(name, dir_fd=root, follow_symlinks=False)):
                raise ValueError("Filesystem feature probe lost its original file identity")
            os.unlink(name, dir_fd=root)
        finally:
            os.close(descriptor)


def observe_reflink(source, target):
    original = b"Lurker copy-on-write probe\n"
    if os.pwrite(source, original, 0) != len(original):
        raise ValueError("Btrfs feature probe could not write its test bytes")
    try:
        fcntl.ioctl(target, FICLONE, source)
    except OSError as error:
        status = "unsupported" if error.errno in UNSUPPORTED else "unknown"
        return {"status": status, "operation": "FICLONE", "errno": error.errno}
    same = os.pread(target, len(original) + 1, 0) == original
    changed = os.pwrite(target, b"X", 0) == 1
    separate = os.pread(source, len(original) + 1, 0) == original
    observed = os.pread(target, len(original) + 1, 0) == b"X" + original[1:]
    return {"status": "supported" if same and changed and separate and observed else "unknown",
            "operation": "FICLONE", "cloned_bytes_match": same, "independent_write": changed and separate and observed}


def observe_acl(descriptor, unrelated_uid):
    # Linux version-2 ACL on a private test inode.
    none = 0xffffffff
    expected = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, uid)
        for tag, perm, uid in ((1, 6, none), (2, 4, unrelated_uid), (4, 0, none), (16, 4, none), (32, 0, none))
    )
    try:
        os.setxattr(descriptor, ACL, expected)
        observed = os.getxattr(descriptor, ACL)
    except OSError as error:
        status = "unsupported" if error.errno in UNSUPPORTED else "unknown"
        return {"status": status, "operation": ACL, "errno": error.errno}
    return {"status": "supported" if observed == expected else "unknown", "operation": ACL,
            "requested_hex": expected.hex(), "observed_hex": observed.hex()}


def observe_file_features(guard, unrelated_uid):
    with ExitStack() as descriptors:
        source = descriptors.enter_context(probe_file(guard, "lurker-feature-source"))
        target = descriptors.enter_context(probe_file(guard, "lurker-feature-clone"))
        copy_on_write = observe_reflink(source, target)
        acl = observe_acl(source, unrelated_uid)
        guard.check(writable=True)
    return {"copy-on-write": copy_on_write, "acl": acl}


def observe_btrfs_features(guard, native_btrfs, unrelated_uid):
    mount = guard.check(writable=True)
    if (mount["filesystem"] != "btrfs" or native_btrfs["filesystem"] != "btrfs"
            or native_btrfs["device_id"] != 1 or unrelated_uid in {0, os.getuid()}):
        raise ValueError("Btrfs features require the original Btrfs proof and an unrelated caller")
    return {
        "journal": {"status": "inapplicable", "observation": "Btrfs tree log",
                    "filesystem_uuid": native_btrfs["filesystem_uuid"]},
        **observe_file_features(guard, unrelated_uid),
    }


def observe_block_features(guard, native, unrelated_uid, filesystem, journal):
    mount = guard.check(writable=True)
    mounted_device = (hammer2_mount_matches(mount, native) if filesystem == "hammer2"
                      else native["device"] == mount["filesystem_device"])
    if (mount["filesystem"] != linux_mount_type(filesystem) or native["filesystem"] != filesystem
            or not mounted_device or unrelated_uid in {0, os.getuid()}):
        raise ValueError(f"{filesystem} features require its original filesystem proof and an unrelated caller")
    return {
        "journal": journal | {"filesystem_uuid": native["filesystem_id"]},
        **observe_file_features(guard, unrelated_uid),
    }


def observe_ext4_features(guard, native_ext4, unrelated_uid):
    journal = {"status": "supported" if native_ext4["has_journal"] else "unsupported",
               "observation": "ext4 superblock HAS_JOURNAL"}
    return observe_block_features(guard, native_ext4, unrelated_uid, "ext4", journal)


def observe_xfs_features(guard, native_xfs, unrelated_uid):
    journal = {"status": "supported", "observation": "XFS superblock log geometry",
               "log_blocks": native_xfs["log_blocks"], "internal_log": native_xfs["internal_log"]}
    return observe_block_features(guard, native_xfs, unrelated_uid, "xfs", journal)


def observe_exfat_features(guard, native_exfat, unrelated_uid):
    journal = {"status": "unsupported", "observation": "native exFAT single-FAT profile",
               "fat_count": native_exfat["fat_count"]}
    return observe_block_features(guard, native_exfat, unrelated_uid, "exfat", journal)


def observe_fat32_features(guard, native, unrelated_uid):
    journal = {"status": "unsupported", "observation": "native FAT32", "fat_count": native["fat_count"]}
    return observe_block_features(guard, native, unrelated_uid, "fat32", journal)


def observe_hammer2_features(guard, native_hammer2, unrelated_uid):
    journal = {'status': 'unknown', 'observation': 'HAMMER2 volume identity does not report journal state',
               'filesystem_id': native_hammer2['filesystem_id']}
    return observe_block_features(guard, native_hammer2, unrelated_uid, 'hammer2', journal)


def observe_apfs_features(guard, native_apfs, unrelated_uid):
    journal = {'status': 'unknown', 'observation': 'APFS container identity does not report journal state'}
    return observe_block_features(guard, native_apfs, unrelated_uid, 'apfs', journal)


def observe_zfs_features(guard, native_zfs, unrelated_uid):
    mount = guard.check(writable=True)
    if (mount['filesystem'] != 'zfs' or native_zfs['filesystem'] != 'zfs'
            or native_zfs['mount_id'] != mount['mount_id'] or unrelated_uid in {0, os.getuid()}):
        raise ValueError('OpenZFS features require the original pool and an unrelated caller')
    return {'journal': {'status': 'unknown', 'pool_guid': native_zfs['pool_guid']},
            **observe_file_features(guard, unrelated_uid)}


def observe_ntfs_features(guard, native_ntfs, unrelated_uid):
    mount = guard.check(writable=True)
    if (mount['filesystem'] not in NTFS_MOUNTS.values() or native_ntfs['filesystem'] != 'ntfs'
            or native_ntfs['device'] != mount['filesystem_device'] or unrelated_uid in {0, os.getuid()}):
        raise ValueError('NTFS features require the original native filesystem proof and an unrelated caller')
    return {'journal': {'status': 'unknown', 'observation': 'native boot sector does not report journal state',
                        'filesystem_id': native_ntfs['filesystem_id']},
            **observe_file_features(guard, unrelated_uid)}


def observe_ufs2_features(guard, native_ufs2, unrelated_uid):
    mount = guard.check(writable=True)
    if (mount['filesystem'] not in {'fuse', 'fuse.ufs'} or native_ufs2['filesystem'] != 'ufs2'
            or native_ufs2['mount_id'] != mount['mount_id'] or unrelated_uid in {0, os.getuid()}):
        raise ValueError('UFS2 features require the original driver-backed volume and an unrelated caller')
    return {'journal': {'status': 'unknown', 'observation': 'UFS2 identity fields do not report journal state',
                        'filesystem_id': native_ufs2['filesystem_id']},
            **observe_file_features(guard, unrelated_uid)}


def observe_ufs1_features(guard, native, unrelated_uid):
    mount = guard.check(writable=True)
    if (mount['filesystem'] != 'ufs' or native['filesystem'] != 'ufs1'
            or native['sector_bytes'] != 512 or unrelated_uid in {0, os.getuid()}):
        raise ValueError('UFS1 features require the original native 44bsd filesystem and an unrelated caller')
    return {'journal': {'status': 'unknown', 'observation': 'UFS1 identity fields do not report journal state',
                        'filesystem_id': native['filesystem_id']},
            **observe_file_features(guard, unrelated_uid)}
