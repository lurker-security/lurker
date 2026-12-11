"""Compare the assigned gocryptfs mount with its plain backing and live engine."""

import os

from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import MountGuard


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
    birth = observed.get('birth_sec'), observed.get('birth_usec')
    return (type(uid) is int and uid > 0 and type(session.get('pid')) is int and session['pid'] > 0
            and type(observed.get('pid')) is int and observed['pid'] == session['pid']
            and all(type(value) is int for value in birth) and birth[0] > 0 and 0 <= birth[1] < 1_000_000
            and session.get('birth') == f'{birth[0]}:{birth[1]}' and observed.get('zombie') is False
            and all(type(observed.get(name)) is int and observed[name] == uid for name in ('uid', 'ruid', 'svuid')))
