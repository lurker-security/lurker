"""Run DragonFly directory cases with the installed engines on plain backing."""

import os
import platform

from .bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from .cryfs_profile import inspect_offline_cryfs_create_profile, offline_cryfs_crypto, offline_cryfs_profile_recipe
from .directory_busy import directory_busy_recipe
from .directory_credential_recipe import directory_credential_recipe
from .directory_duplicate import directory_duplicate_recipe
from .directory_profile import directory_profile_recipe

from .directory_preferences import (DirectoryPreferences, directory_destination_recipe, directory_preferences_recipe,
                                    directory_wrong_credential_recipe)
from .dragonfly_plain_fuse import DRAGONFLY_PLAIN_FUSE
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_BACKINGS, administrator_dragonfly_plain_backing_source
from .dragonfly_plain_partition import administrator_dragonfly_plain_partition_source
from .dragonfly_preferences_observer import dragonfly_preferences_observer, dragonfly_preferences_paths
from .mount_paths import mount_root_metadata
from .mount_probe import case_mount_probe
from .pkg_guard import root_path
from .pkg_program import administrator_python
from .qualification_scope import DIRECTORY_ENGINES


OPERATION = 'dragonfly-preferences'


def dragonfly_preferences_recipe(backend):
    if backend not in DIRECTORY_ENGINES:
        raise ValueError('DragonFly R02 requires an assigned directory engine')
    return directory_preferences_recipe('dragonflybsd', backend, 'hammer2', OPERATION)


def dragonfly_directory_lifecycle_recipe(backend, filesystem='hammer2', *, assigned=False):
    if backend not in DIRECTORY_ENGINES or filesystem not in DRAGONFLY_PLAIN_BACKINGS or (assigned and filesystem != 'hammer2'):
        raise ValueError('DragonFly V02 requires an assigned native directory engine and backing')
    base = directory_preferences_recipe('dragonflybsd', backend, filesystem, OPERATION)
    if assigned:
        base.update(key=base['key'].replace('/file-backed-dir/', '/device-backed-dir/'), fixture='assigned-gpt-partition')
        base['parameters']['assigned_partition'] = True
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem != 'hammer2':
        recipe['parameters']['filesystem'] = filesystem
    return recipe


def dragonfly_directory_profile_recipe(backend):
    preferences = dragonfly_preferences_recipe(backend)
    return offline_cryfs_profile_recipe(preferences) if backend == 'cryfs' else directory_profile_recipe(preferences)


class DragonFlyPreferences(DirectoryPreferences):
    filesystem = 'hammer2'

    def __init__(self, case, inputs, identity, state, owner, crypto=None, *, assignment=None):
        super().__init__(case, inputs, identity, state, owner)
        self.cryfs_crypto = crypto
        self.filesystem = case.recipe['parameters'].get('filesystem', 'hammer2')
        self.assignment = assignment
        if self.cli != '/usr/local/bin/lurker':
            raise ValueError('DragonFly preferences require the native installed CLI')
        try:
            if identity.sudo != '/usr/local/bin/sudo' or not os.access(root_path(identity.sudo, single=True), os.X_OK):
                raise ValueError('DragonFly preferences require native executable sudo')
            self.sudo = identity.sudo
            self.admin = administrator_python()
            if self.filesystem in DRAGONFLY_PLAIN_FUSE:
                formatter, driver = DRAGONFLY_PLAIN_FUSE[self.filesystem]
                for executable in (formatter[0], driver):
                    if not os.access(root_path(executable), os.X_OK):
                        raise ValueError('DragonFly FUSE backing requires executable native tools')
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': f'dragonfly.{self.filesystem}-preferences-tools', 'problem': str(error)})
        self.program = (administrator_dragonfly_plain_partition_source() if assignment is not None
                        else administrator_dragonfly_plain_backing_source(self.filesystem))
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment)
        _, self.point = dragonfly_preferences_paths(self.transaction)
        self.read = dragonfly_preferences_observer(owner, self.transaction)
        self.probe.dragonfly_authority = self.observe_native_mount

    def backing_request(self, action):
        request = super().backing_request(action)
        if self.assignment is not None:
            request['assignment'] = self.assignment
        return request

    def cli_argv(self, action, operands):
        argv = super().cli_argv(action, operands)
        if action == 'create' and self.backend != 'cryfs':
            return argv
        return [self.sudo, '-n', '--', *argv]

    def observe_native_mount(self, path):
        if path != str(self.point):
            raise ValueError('DragonFly preferences observer requires the original mountpoint')
        return self.read('mount')

    def session_remains(self):
        return bool(self.read('sessions')['sessions'])

    def exercise_create_profile(self, secret):
        if self.backend == 'cryfs':
            return inspect_offline_cryfs_create_profile(self, secret, self.cryfs_crypto)
        return super().exercise_create_profile(secret)

    def observe_mount(self):
        current = self.probe.read_mount(str(self.point))
        if (self.cipher is None or mount_root_metadata(self.vault.lstat()) != self.cipher
                or current['filesystem'] != 'fuse' or current['readonly'] is not False
                or current['root']['uid'] != self.identity.uid):
            raise ValueError('DragonFly plaintext mount differs from the original directory vault')
        [session] = self.read('sessions')['sessions']
        if not self.native_session_matches(session, current, 'dragonfly'):
            raise ValueError('DragonFly directory session differs from the native folder mount')
        return current

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'mount': mount, 'work': str(self.case.work),
                'compiled': self.compiled, 'transaction': self.transaction, 'lock': self.owner}

    @staticmethod
    def storage_restored(before, after):
        return before == after


def dragonfly_preferences_case(case, inputs, identity, state, owner, archive=None, *, assignments=()):
    expected = dragonfly_preferences_recipe(case.recipe['parameters']['backend'])
    if case.recipe['id'] == 'V02':
        expected = dragonfly_directory_lifecycle_recipe(case.recipe['parameters']['backend'],
                                                        case.recipe['parameters'].get('filesystem', 'hammer2'),
                                                        assigned=case.recipe['parameters'].get('assigned_partition', False))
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
        expected = dragonfly_directory_profile_recipe(case.recipe['parameters']['backend'])
    if (identity.system != 'DragonFly' or platform.system() != 'DragonFly' or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('DragonFly preferences require the original assigned login and recipe')
    assignment = None
    if expected['parameters'].get('assigned_partition'):
        selected = [item for item in assignments if item['kind'] == 'guest-disk'
                    and item['transport'] == 'ata' and 'partition_uuid' in item]
        if len(selected) != 1:
            case.block('device', {'capability': 'assigned-dragonfly-ata-gpt-partition', 'assignments': len(selected)})
        assignment = selected[0]
    crypto = offline_cryfs_crypto(case, inputs) if expected['id'] == 'V09' and expected['parameters']['backend'] == 'cryfs' else None
    return run_bsd_directory_case(DragonFlyPreferences(case, inputs, identity, state, owner, crypto, assignment=assignment), archive)
