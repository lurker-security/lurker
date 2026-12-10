"""Run the installed NetBSD CryFS workloads on their plain FFS backing."""

import os
from pathlib import Path
import platform

from .bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from .cryfs_profile import cryfs_profile_recipe, inspect_cryfs_create_profile
from .directory_busy import directory_busy_recipe
from .directory_credential_recipe import directory_credential_recipe
from .directory_duplicate import directory_duplicate_recipe

from .directory_preferences import (DirectoryPreferences, case_sessions, directory_destination_recipe,
                                    directory_preferences_recipe, directory_wrong_credential_recipe)
from .mount_paths import mount_root_metadata
from .mount_probe import case_mount_probe
from .netbsd_cryfs_mapping import cryfs_mount_matches
from .netbsd_guard import administrator_python, root_path
from .netbsd_plain_ffs import administrator_netbsd_plain_ffs_source


OPERATION = 'netbsd-preferences'
CRYFS_BINARY = Path('/usr/pkg/libexec/lurker/backends/cryfs')


def netbsd_preferences_recipe():
    return directory_preferences_recipe('netbsd', 'cryfs', 'ufs2', OPERATION)


def netbsd_directory_lifecycle_recipe(filesystem='ufs2'):
    if filesystem not in ('ufs1', 'ufs2'):
        raise ValueError('NetBSD V02 requires its native FFS backing')
    base = directory_preferences_recipe('netbsd', 'cryfs', filesystem, OPERATION)
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem == 'ufs1':
        recipe['parameters']['filesystem'] = filesystem
    return recipe


def netbsd_cryfs_profile_recipe():
    return cryfs_profile_recipe(netbsd_preferences_recipe())


class NetBSDPreferences(DirectoryPreferences):
    filesystem = 'ufs2'

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        self.filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
        if self.cli != '/usr/pkg/bin/lurker':
            raise ValueError('NetBSD preferences require the native installed CLI')
        try:
            if identity.sudo != '/usr/pkg/bin/sudo' or not os.access(root_path(identity.sudo, single=True), os.X_OK):
                raise ValueError('NetBSD preferences require native executable sudo')
            self.sudo = identity.sudo
            self.admin = administrator_python()
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'netbsd.plain-ffs-tools', 'filesystem': self.filesystem, 'problem': str(error)})
        self.program = administrator_netbsd_plain_ffs_source(self.filesystem)
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment)
        self.installed = state['installed']

    def exercise_create_profile(self, secret):
        inspect_cryfs_create_profile(self, secret, CRYFS_BINARY, self.installed, root_path)

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['root']['uid'] != self.identity.uid or current['fsid_authority'] != 'descriptor'
                or not cryfs_mount_matches(current, str(self.vault))):
            raise ValueError('NetBSD plaintext mount differs from the original CryFS vault')
        [session] = case_sessions(self.vault, self.point)
        if not self.native_session_matches(session, current, 'netbsd'):
            raise ValueError('NetBSD CryFS session differs from the native folder mount')
        return current

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work),
                'compiled': self.compiled, 'vault': str(self.vault)}

    @staticmethod
    def storage_restored(before, after):
        return before == after


def netbsd_preferences_case(case, inputs, identity, state, owner, archive=None):
    expected = netbsd_preferences_recipe()
    if case.recipe['id'] == 'V02':
        expected = netbsd_directory_lifecycle_recipe(case.recipe['parameters'].get('filesystem', 'ufs2'))
    elif case.recipe['id'] == 'R07':
        expected = directory_credential_recipe(expected)
    elif case.recipe['id'] == 'V04':
        expected = directory_wrong_credential_recipe(expected)
    elif case.recipe['id'] == 'V05':
        expected = directory_duplicate_recipe(expected)
    elif case.recipe['id'] == 'V06':
        expected = directory_busy_recipe(expected)
    elif case.recipe['id'] == 'V07':
        expected = directory_destination_recipe(expected)
    elif case.recipe['id'] == 'V09':
        expected = netbsd_cryfs_profile_recipe()
    if (identity.system != 'NetBSD' or platform.system() != 'NetBSD' or identity.host_id != 'netbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('NetBSD preferences require the original assigned login and recipe')
    return run_bsd_directory_case(NetBSDPreferences(case, inputs, identity, state, owner), archive)
