"""Run the installed NetBSD CryFS workloads on their plain backing."""

import os
from pathlib import Path
import platform

from lurker_lab.suites.bsd.bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from lurker_lab.suites.bsd.bsd_worker_loss import BSDWorkerLoss, bsd_worker_loss_recipe
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.cryfs_profile import cryfs_profile_recipe, inspect_cryfs_create_profile
from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe
from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe

from lurker_lab.suites.directories.directory_preferences import (DirectoryPreferences, case_sessions, directory_destination_recipe,
                                    directory_preferences_recipe, directory_wrong_credential_recipe)
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from .netbsd_cryfs_mapping import cryfs_mount_matches
from .netbsd_cgd_chain import NETBSD_HAMMER2_TOOLS
from .netbsd_guard import administrator_python, root_path
from .netbsd_ntfs_case import admit_ntfs
from .netbsd_plain_ffs import (NETBSD_PLAIN_BACKINGS, NETBSD_PLAIN_EXT4_FORMAT, NETBSD_PLAIN_EXT4_MOUNT,
                               NETBSD_PLAIN_ZFS_TOOLS, administrator_netbsd_plain_ffs_source)


OPERATION = 'netbsd-preferences'
CRYFS_BINARY = Path('/usr/pkg/libexec/lurker/backends/cryfs')


def netbsd_preferences_recipe():
    return directory_preferences_recipe('netbsd', 'cryfs', 'ufs2', OPERATION)


def netbsd_worker_loss_recipe():
    return bsd_worker_loss_recipe(netbsd_preferences_recipe())


def netbsd_directory_lifecycle_recipe(filesystem='ufs2'):
    if filesystem not in NETBSD_PLAIN_BACKINGS:
        raise ValueError('NetBSD V02 requires an admitted plain backing')
    base = directory_preferences_recipe('netbsd', 'cryfs', filesystem, OPERATION)
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem != 'ufs2':
        recipe['parameters']['filesystem'] = filesystem
    if filesystem == 'ntfs':
        recipe['assertions'].insert(1, assertion('ntfs-prerequisites-ready'))
    return recipe


def netbsd_cryfs_profile_recipe():
    return cryfs_profile_recipe(netbsd_preferences_recipe())


class NetBSDPreferences(DirectoryPreferences):
    filesystem = 'ufs2'
    reboot_backing = False

    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
        if self.cli != '/usr/pkg/bin/lurker':
            raise ValueError('NetBSD preferences require the native installed CLI')
        if self.filesystem == 'ntfs':
            admit_ntfs(case, self.environment)
        try:
            if identity.sudo != '/usr/pkg/bin/sudo' or not os.access(root_path(identity.sudo, single=True), os.X_OK):
                raise ValueError('NetBSD preferences require native executable sudo')
            self.sudo = identity.sudo
            self.admin = administrator_python()
            tools = {'ext4': (NETBSD_PLAIN_EXT4_FORMAT[0], NETBSD_PLAIN_EXT4_MOUNT),
                     'hammer2': NETBSD_HAMMER2_TOOLS, 'zfs': NETBSD_PLAIN_ZFS_TOOLS}.get(self.filesystem, ())
            for tool in tools:
                if not os.access(root_path(tool), os.X_OK):
                    raise ValueError(f'NetBSD {self.filesystem} backing requires executable native tools')
        except (OSError, ValueError) as error:
            backing = 'ffs' if self.filesystem in {'ufs1', 'ufs2'} else self.filesystem
            capability = f'netbsd.plain-{backing}-tools'
            case.block('setup', {'capability': capability, 'filesystem': self.filesystem, 'problem': str(error)})
        self.program = administrator_netbsd_plain_ffs_source(self.filesystem, allow_reboot=self.reboot_backing)
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        self.installed = state['installed']

    def run(self):
        # Loading a driver can also load dependencies such as solaris for ZFS.
        # Record that prerequisite before taking the fixture's baseline inventory.
        if self.filesystem in {'hammer2', 'zfs'}:
            module = self.backing_action('enable-module', 'preferences-enable-module')
            if module.get('filesystem') != self.filesystem or module.get('status') not in {'ready', 'blocked'}:
                raise ValueError('NetBSD module observation differs from the assigned backing')
            if module['status'] == 'blocked':
                self.case.block('setup', {'capability': f'netbsd.{self.filesystem}-module'})
        return super().run()

    def exercise_create_profile(self, secret):
        inspect_cryfs_create_profile(self, secret, CRYFS_BINARY, self.installed, root_path)

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if self.filesystem not in {'ufs1', 'ufs2'}:
            backing = self.backing['backing']
            row = backing['mount']
            native = self.probe.read_mount(row['target'])
            if (native['source'] != row['source'] or native['filesystem'] != row['type'] or native['readonly'] is not False
                    or native['root'] != backing['root'] or native['mount_id'] == current['mount_id']):
                raise ValueError('NetBSD backing descriptor differs from the original writable mount')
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


class NetBSDWorkerLoss(BSDWorkerLoss, NetBSDPreferences):
    pass


def netbsd_preferences_case(case, inputs, identity, state, owner, archive=None):
    expected = netbsd_preferences_recipe()
    implementation = NetBSDPreferences
    if case.recipe['id'] == 'V02':
        expected = netbsd_directory_lifecycle_recipe(case.recipe['parameters'].get('filesystem', 'ufs2'))
    elif case.recipe['id'] == 'R03':
        expected = netbsd_worker_loss_recipe()
        implementation = NetBSDWorkerLoss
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
    return run_bsd_directory_case(implementation(case, inputs, identity, state, owner), archive)
