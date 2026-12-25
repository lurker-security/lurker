"""Run directory workloads with the installed OpenBSD CryFS engine on a plain backing."""

import os
import platform

from lurker_lab.suites.bsd.bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from lurker_lab.suites.bsd.bsd_worker_loss import bsd_worker_loss_recipe
from lurker_lab.suites.directories.cryfs_profile import inspect_offline_cryfs_create_profile, offline_cryfs_crypto, offline_cryfs_profile_recipe
from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe
from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe

from lurker_lab.suites.directories.directory_preferences import (DirectoryPreferences, directory_destination_recipe, directory_preferences_recipe,
                                    directory_wrong_credential_recipe)
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from .openbsd_exchange_filesystem import require_openbsd_exchange_tools
from .openbsd_plain_ffs import OPENBSD_PLAIN_BACKINGS, administrator_openbsd_plain_ffs_source
from .openbsd_preferences_observer import openbsd_preferences_observer, openbsd_preferences_paths
from .openbsd_worker_loss import OpenBSDWorkerLoss


OPERATION = 'openbsd-preferences'


def openbsd_preferences_recipe():
    return directory_preferences_recipe('openbsd', 'cryfs', 'ufs2', OPERATION)


def openbsd_worker_loss_recipe():
    return bsd_worker_loss_recipe(openbsd_preferences_recipe())


def openbsd_directory_lifecycle_recipe(filesystem='ufs2'):
    if filesystem not in OPENBSD_PLAIN_BACKINGS:
        raise ValueError('OpenBSD V02 requires its assigned native backing')
    base = directory_preferences_recipe('openbsd', 'cryfs', filesystem, OPERATION)
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem != 'ufs2':
        recipe['parameters']['filesystem'] = filesystem
    return recipe


def openbsd_cryfs_profile_recipe():
    return offline_cryfs_profile_recipe(openbsd_preferences_recipe())


class OpenBSDPreferences(DirectoryPreferences):
    reboot_backing = False

    def __init__(self, case, inputs, identity, state, owner, crypto=None, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.filesystem = case.recipe['parameters'].get('filesystem', 'ufs2')
        self.cryfs_crypto = crypto
        if self.cli != '/usr/local/bin/lurker':
            raise ValueError('OpenBSD preferences require the native installed CLI')
        try:
            if identity.sudo != '/usr/local/bin/sudo' or not os.access(root_path(identity.sudo, single=True), os.X_OK):
                raise ValueError('OpenBSD preferences require native executable sudo')
            self.sudo = identity.sudo
            self.admin = administrator_python()
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'openbsd.ffs2-preferences-tools', 'problem': str(error)})
        if self.filesystem == 'ntfs':
            require_openbsd_exchange_tools(case, self.filesystem)
        self.program = administrator_openbsd_plain_ffs_source(self.filesystem, allow_reboot=self.reboot_backing)
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        _, self.point = openbsd_preferences_paths(self.transaction)
        self.read = openbsd_preferences_observer(owner, self.transaction, allow_confirmed_reboot=after_reboot)
        self.probe.openbsd_authority = self.observe_native_mount

    def cli_argv(self, action, operands):
        return [self.sudo, '-n', '--', *super().cli_argv(action, operands)]

    def observe_native_mount(self, path):
        if path != str(self.point):
            raise ValueError('OpenBSD preferences observer requires the original mountpoint')
        return self.read('mount')

    def directory_processes(self):
        # OpenBSD keeps the caller's session in the privileged runtime.
        return self.adapter.directory_processes(self.vault, self.point, self.backend, self.cipher,
                                                sessions=self.read('sessions')['sessions'])

    def session_remains(self):
        return bool(self.read('sessions')['sessions'])

    def directory_state(self):
        if self.dispatch:
            return super().directory_state()
        return {'mounted': self.mounted(), 'sessions': len(self.read('sessions')['sessions'])}

    def exercise_create_profile(self, secret):
        return inspect_offline_cryfs_create_profile(self, secret, self.cryfs_crypto)

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['filesystem'] != 'fuse' or current['readonly'] is not False
                or current['root']['uid'] != self.identity.uid):
            raise ValueError('OpenBSD plaintext mount differs from the original CryFS vault')
        [session] = self.read('sessions')['sessions']
        if not self.native_session_matches(session, current, 'openbsd'):
            raise ValueError('OpenBSD CryFS session differs from the native folder mount')
        return current

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work),
                'compiled': self.compiled, 'transaction': self.transaction, 'lock': self.owner}

    @staticmethod
    def storage_restored(before, after):
        return before == after


def openbsd_preferences_case(case, inputs, identity, state, owner, archive=None):
    expected = openbsd_preferences_recipe()
    implementation = OpenBSDPreferences
    if case.recipe['id'] == 'V02':
        expected = openbsd_directory_lifecycle_recipe(case.recipe['parameters'].get('filesystem', 'ufs2'))
    elif case.recipe['id'] == 'R03':
        expected = openbsd_worker_loss_recipe()
        implementation = OpenBSDPreferencesWorkerLoss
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
        expected = openbsd_cryfs_profile_recipe()
    if (identity.system != 'OpenBSD' or platform.system() != 'OpenBSD' or identity.host_id != 'openbsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('OpenBSD preferences require the original assigned login and recipe')
    crypto = offline_cryfs_crypto(case, inputs) if expected['id'] == 'V09' else None
    return run_bsd_directory_case(implementation(case, inputs, identity, state, owner, crypto), archive)


class OpenBSDPreferencesWorkerLoss(OpenBSDWorkerLoss, OpenBSDPreferences):
    """Run the BSD fault lifecycle with the OpenBSD administrator observer."""
