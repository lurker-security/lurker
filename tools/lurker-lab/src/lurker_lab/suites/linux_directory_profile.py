"""Inspect the create profile left by an installed Linux directory engine."""

import os
import platform
import stat

from .catalog import assertion
from .cryptomator_profile import cryptomator_create_profile
from .file_objects import identity as file_identity
from .gocryptfs_profile import gocryptfs_create_profile
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata, open_mount_directory


OPERATION = 'linux-directory-create-profile'
PROFILE_READERS = {
    'gocryptfs': (gocryptfs_create_profile, ('gocryptfs.conf',)),
    'cryptomator': (cryptomator_create_profile, ('vault.cryptomator', 'masterkey.cryptomator')),
}


def linux_directory_profile_recipe(host, backend):
    if backend not in PROFILE_READERS:
        raise ValueError('Directory create profile requires an implemented metadata reader')
    recipe = linux_preferences_recipe(host, backend)
    recipe.update(id='V09', suite='storage', operation=OPERATION, key=recipe['key'].replace('/R02/', '/V09/'))
    checks = recipe['assertions']
    recipe['assertions'] = checks[:6] + [assertion('native-create-profile-match'), assertion('created-vault-closed')] + checks[-3:]
    return recipe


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


def read_linux_directory_profile(vault, expected, uid, gid, backend):
    reader, leaves = PROFILE_READERS[backend]
    directory = open_mount_directory(str(vault), traverse_only=True)
    try:
        if (mount_root_metadata(os.fstat(directory)) != expected or expected['mode'] != 0o40700
                or (expected['uid'], expected['gid']) != (uid, gid)):
            raise ValueError('Create profile requires its original private ciphertext directory')
        observations = {leaf: read_profile_file(directory, expected, leaf) for leaf in leaves}
        if (mount_root_metadata(vault.lstat()) != expected
                or any(observed != file_identity(os.stat(leaf, dir_fd=directory, follow_symlinks=False))
                       for leaf, (_, observed) in observations.items())):
            raise ValueError('Directory metadata changed before the observation was complete')
        return reader(*(packet for packet, _ in observations.values()))
    finally:
        os.close(directory)


class LinuxDirectoryProfile(LinuxPreferences):
    def exercise(self, secret):
        self.create_vault(secret)
        try:
            profile = read_linux_directory_profile(self.vault, self.cipher, self.identity.uid, os.getgid(), self.backend)
        except (OSError, ValueError, TypeError, KeyError) as error:
            profile = {'error_type': type(error).__name__, 'problem': str(error) if isinstance(error, ValueError) else 'native-read'}
        self.case.add_evidence('directory-create-profile', profile)
        self.case.check('native-create-profile-match', profile.get('format') == self.backend)
        self.case.check('created-vault-closed', not os.path.ismount(self.point) and not self.session_remains()
                        and self.backing_action('observe', 'profile-backing') == self.backing)


def linux_directory_profile_case(case, inputs, identity, state, owner):
    expected = linux_directory_profile_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory profile inspection requires its original Linux login and recipe')
    LinuxDirectoryProfile(case, inputs, identity, state, owner).run()
