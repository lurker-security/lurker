"""Inspect the create profile left by the installed Linux gocryptfs route."""

import os
import platform
import stat

from .catalog import assertion
from .file_objects import identity as file_identity
from .gocryptfs_profile import gocryptfs_create_profile
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata, open_mount_directory


OPERATION = 'linux-gocryptfs-profile'


def linux_gocryptfs_profile_recipe(host):
    recipe = linux_preferences_recipe(host, 'gocryptfs')
    recipe.update(id='V09', suite='storage', operation=OPERATION, key=recipe['key'].replace('/R02/', '/V09/'))
    checks = recipe['assertions']
    recipe['assertions'] = checks[:6] + [assertion('native-create-profile-match'), assertion('created-vault-closed')] + checks[-3:]
    return recipe


def read_linux_gocryptfs_profile(vault, expected, uid, gid):
    directory = open_mount_directory(str(vault))
    try:
        if mount_root_metadata(os.fstat(directory)) != expected:
            raise ValueError('gocryptfs profile requires its original ciphertext directory')
        leaf = 'gocryptfs.conf'
        descriptor = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                    or info.st_dev != expected['device'] or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}
                    or not 0 < info.st_size <= 16384):
                raise ValueError('gocryptfs config requires an owned private regular file')
            packet = os.read(descriptor, 16385)
            if (len(packet) != info.st_size or file_identity(info) != file_identity(os.fstat(descriptor))
                    or file_identity(info) != file_identity(os.stat(leaf, dir_fd=directory, follow_symlinks=False))
                    or mount_root_metadata(vault.lstat()) != expected):
                raise ValueError('gocryptfs config changed during its bounded read')
            return gocryptfs_create_profile(packet)
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


class LinuxGocryptfsProfile(LinuxPreferences):
    def exercise(self, secret):
        self.create_vault(secret)
        try:
            profile = read_linux_gocryptfs_profile(self.vault, self.cipher, self.identity.uid, os.getgid())
        except (OSError, ValueError, TypeError, KeyError) as error:
            profile = {'error_type': type(error).__name__, 'problem': str(error) if isinstance(error, ValueError) else 'native-read'}
        self.case.add_evidence('directory-create-profile', profile)
        self.case.check('native-create-profile-match', profile.get('format') == 'gocryptfs')
        self.case.check('created-vault-closed', not os.path.ismount(self.point) and not self.session_remains()
                        and self.backing_action('observe', 'profile-backing') == self.backing)


def linux_gocryptfs_profile_case(case, inputs, identity, state, owner):
    expected = linux_gocryptfs_profile_recipe(identity.host_id)
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('gocryptfs profile inspection requires its original Linux login and recipe')
    LinuxGocryptfsProfile(case, inputs, identity, state, owner).run()
