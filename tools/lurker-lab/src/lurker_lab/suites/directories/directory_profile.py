"""Read the public create profile from an assigned directory vault."""

import hashlib
import os
import stat
import struct

from lurker_lab.suites.planning.catalog import assertion
from .cryptomator_profile import cryptomator_create_profile
from lurker_lab.suites.file_crypto.file_objects import identity as file_identity
from .gocryptfs_profile import gocryptfs_create_profile
from lurker_lab.common.mount_paths import mount_root_metadata


PROFILE_READERS = {
    'gocryptfs': (gocryptfs_create_profile, ('gocryptfs.conf',)),
    'cryptomator': (cryptomator_create_profile, ('vault.cryptomator', 'masterkey.cryptomator')),
}
CRYFS_MAGIC = b'cryfs.config;1;scrypt\0'


def cryfs_create_profile(packet):
    """Read the pinned CryFS public envelope without decoding secret fields."""
    if len(packet) != 1134 or not packet.startswith(CRYFS_MAGIC):
        raise ValueError('CryFS configuration differs from the stable scrypt envelope')
    # The length, N, r and p precede a 32-byte salt and the encrypted profile.
    if struct.unpack_from('<QQII', packet, len(CRYFS_MAGIC)) != (48, 1048576, 4, 8):
        raise ValueError('CryFS configuration differs from the pinned scrypt cost')
    return {'format': 'cryfs', 'envelope_version': 1, 'kdf': 'scrypt', 'n': 1048576,
            'r': 4, 'p': 8, 'salt_bytes': 32, 'config_sha256': hashlib.sha256(packet).hexdigest()}


DIRECTORY_PROFILE_READERS = PROFILE_READERS | {'cryfs': (cryfs_create_profile, ('cryfs.config',))}


def directory_profile_recipe(preferences, *, cleanup_checks=3, authenticated_cryfs=False):
    backends = {'cryfs'} if authenticated_cryfs else PROFILE_READERS
    if preferences['id'] != 'R02' or preferences['parameters']['backend'] not in backends:
        raise ValueError('Directory create profile requires an assigned fixture and metadata reader')
    checks = preferences['assertions']
    profile_checks = [assertion('native-create-profile-match'), assertion('created-vault-closed')]
    return preferences | {'id': 'V09', 'suite': 'storage', 'key': preferences['key'].replace('/R02/', '/V09/'),
                          'assertions': checks[:6] + profile_checks + checks[-cleanup_checks:]}


def read_profile_file(directory, metadata, leaf):
    descriptor = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        unsafe_mode = 0o7000 | 0o111 | 0o022
        if (not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid) != (metadata['uid'], metadata['gid'])
                or info.st_dev != metadata['device'] or info.st_nlink != 1 or info.st_mode & unsafe_mode or not info.st_mode & 0o400
                or not 0 < info.st_size <= 16384):
            raise ValueError('Directory metadata requires an owned protected regular file')
        packet = os.read(descriptor, 16385)
        observed = file_identity(info)
        if len(packet) != info.st_size or observed != file_identity(os.fstat(descriptor)):
            raise ValueError('Directory metadata changed during its bounded read')
        return packet, observed
    finally:
        os.close(descriptor)


def read_directory_profile(vault, expected, backing, backend, *, authenticate=None):
    reader, leaves = DIRECTORY_PROFILE_READERS[backend]
    parent_path = vault.parent
    if not parent_path.is_absolute() or '..' in parent_path.parts or str(parent_path) != backing['path']:
        raise ValueError('Create profile requires its assigned backing directory path')
    parent_metadata = {name: backing[name] for name in ('device', 'inode', 'uid', 'gid', 'mode')}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(parent_path, flags)
    try:
        if mount_root_metadata(os.fstat(parent)) != parent_metadata or parent_metadata['mode'] != 0o40700:
            raise ValueError('Create profile backing directory differs from its admitted identity')
        directory = os.open(vault.name, flags, dir_fd=parent)
        try:
            if (mount_root_metadata(os.fstat(directory)) != expected or expected['mode'] != 0o40700
                    or any(expected[name] != backing[name] for name in ('device', 'uid', 'gid'))):
                raise ValueError('Create profile requires its original private ciphertext directory')
            observations = {leaf: read_profile_file(directory, expected, leaf) for leaf in leaves}
            if (mount_root_metadata(parent_path.lstat()) != parent_metadata
                    or mount_root_metadata(os.stat(vault.name, dir_fd=parent, follow_symlinks=False)) != expected
                    or any(observed != file_identity(os.stat(leaf, dir_fd=directory, follow_symlinks=False))
                           for leaf, (_, observed) in observations.items())):
                raise ValueError('Directory metadata changed before the observation was complete')
            return (authenticate or reader)(*(packet for packet, _ in observations.values()))
        finally:
            os.close(directory)
    finally:
        os.close(parent)
