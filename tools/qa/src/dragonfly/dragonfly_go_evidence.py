"""Compare the assigned gocryptfs mount with its plain backing and live engine."""

import os

from lurker_lab.suites.bsd.bsd_process_exit import bsd_process_matches
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard


def gocryptfs_capacity(vault, cipher, mount, uid, probe):
    """Observe total capacity through the caller's two original descriptors."""
    source = open_mount_directory(str(vault))
    try:
        with MountGuard(mount['mountpoint'], mount, uid, probe) as guard:
            if mount_root_metadata(os.fstat(source)) != cipher or cipher['device'] == mount['root']['device']:
                raise ValueError('gocryptfs capacity requires the separate original ciphertext filesystem')
            backing = os.fstatvfs(source)
            plaintext = os.fstatvfs(guard.descriptor)
            if mount_root_metadata(vault.lstat()) != cipher or guard.check(writable=True) != mount:
                raise ValueError('gocryptfs capacity lost its original source or mount')
    finally:
        os.close(source)
    return {'page_bytes': os.sysconf('SC_PAGE_SIZE'), 'backing_bytes': backing.f_blocks * backing.f_frsize,
            'mount_bytes': plaintext.f_blocks * plaintext.f_frsize, 'mount_block_bytes': plaintext.f_bsize,
            'mount_fragment_bytes': plaintext.f_frsize}


def gocryptfs_capacity_matches(value):
    page = value['page_bytes']
    return (page > 0 and value['backing_bytes'] >= page and value['mount_bytes'] > 0
            and value['mount_block_bytes'] == value['mount_fragment_bytes'] == page
            and 0 <= value['backing_bytes'] - value['mount_bytes'] < page)


def gocryptfs_caller_process(session, observed, uid):
    """Match the live native PID, birth and user IDs to the held session."""
    return type(uid) is int and uid > 0 and bsd_process_matches(session, observed, uid)
