"""Run DragonFly directory cases with the installed engines on plain backing."""

import os
import platform

from lurker_lab.suites.bsd.bsd_directory_lifecycle import bsd_directory_lifecycle_recipe, run_bsd_directory_case
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.directories.cryfs_profile import inspect_offline_cryfs_create_profile, offline_cryfs_crypto, offline_cryfs_profile_recipe
from lurker_lab.suites.directories.directory_busy import directory_busy_recipe
from lurker_lab.suites.directories.directory_credential_recipe import directory_credential_recipe
from lurker_lab.suites.directories.directory_duplicate import directory_duplicate_recipe
from lurker_lab.suites.directories.directory_lifecycle import directory_lifecycle_assertions
from lurker_lab.suites.directories.directory_profile import directory_profile_recipe

from lurker_lab.suites.directories.directory_preferences import (DirectoryPreferences, directory_destination_recipe, directory_preferences_recipe,
                                    directory_wrong_credential_recipe)
from .dragonfly_folder_roles import NATIVE_PROGRAM
from .dragonfly_go_evidence import gocryptfs_caller_process, gocryptfs_capacity, gocryptfs_capacity_matches
from .dragonfly_modules import prepare_mapper
from .dragonfly_plain_fuse import DRAGONFLY_PLAIN_FUSE
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_BACKINGS, administrator_dragonfly_plain_backing_source
from .dragonfly_plain_partition import administrator_dragonfly_plain_partition_source
from .dragonfly_preferences_observer import dragonfly_preferences_observer, dragonfly_preferences_paths
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


OPERATION = 'dragonfly-preferences'
GO_MOUNT_CHECKS = ('capacity-page-rounded', 'engine-caller-uid')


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
        base['parameters'].update(assigned_partition=True, native_virtual_disk=True)
    recipe = bsd_directory_lifecycle_recipe(base)
    if filesystem != 'hammer2':
        recipe['parameters']['filesystem'] = filesystem
    return with_file_prerequisite(recipe)


def dragonfly_plain_assignment(case, assignments):
    if assignments in ((), []) and case.recipe['parameters'].get('native_virtual_disk') is True:
        return None
    selected = [item for item in assignments if item.get('kind') == 'guest-disk'
                and item.get('transport') == 'ata' and 'partition_uuid' in item]
    if len(selected) != 1:
        case.block('device', {'capability': 'assigned-dragonfly-ata-gpt-partition', 'assignments': len(selected)})
    return selected[0]


def dragonfly_directory_profile_recipe(backend):
    preferences = dragonfly_preferences_recipe(backend)
    return offline_cryfs_profile_recipe(preferences) if backend == 'cryfs' else directory_profile_recipe(preferences)


def dragonfly_go_backing_recipe(filesystem):
    recipe = dragonfly_directory_lifecycle_recipe('gocryptfs', filesystem)
    checks = directory_lifecycle_assertions(filesystem, ('installed-artifact-match',), mount_checks=GO_MOUNT_CHECKS)
    return recipe | {'id': 'Y04', 'key': recipe['key'].replace('/V02/', '/Y04/'), 'suite': 'platform', 'assertions': checks}


class DragonFlyPreferences(DirectoryPreferences):
    filesystem = 'hammer2'
    reboot_backing = False

    def __init__(self, case, inputs, identity, state, owner, crypto=None, *, assignment=None, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        self.cryfs_crypto = crypto
        self.filesystem = case.recipe['parameters'].get('filesystem', 'hammer2')
        self.assignment = assignment
        self.after_reboot = after_reboot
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
        self.partition_backing = case.recipe['parameters'].get('assigned_partition', False)
        if self.partition_backing:
            self.program = administrator_dragonfly_plain_partition_source(
                allow_reboot=self.reboot_backing, virtual_disk=assignment is None)
        else:
            self.program = administrator_dragonfly_plain_backing_source(self.filesystem, allow_reboot=self.reboot_backing)
        self.compiled, self.probe = case_mount_probe(case, inputs.tools['cc'], self.environment, after_reboot=after_reboot)
        _, self.point = dragonfly_preferences_paths(self.transaction)
        self.read = dragonfly_preferences_observer(owner, self.transaction, allow_confirmed_reboot=self.reboot_backing)
        self.probe.dragonfly_authority = self.observe_native_mount
        if case.recipe['id'] == 'Y04':
            self.native_sha256 = state['installed']['files'][NATIVE_PROGRAM.lstrip('/')]['sha256']

    def backing_request(self, action):
        request = super().backing_request(action)
        if self.partition_backing:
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

    def observe_go_mount(self, phase, mount):
        case = self.case
        try:
            capacity = gocryptfs_capacity(self.vault, self.cipher, mount, self.identity.uid, self.probe)
            case.add_evidence(phase + '-capacity', capacity)
            capacity_matches = gocryptfs_capacity_matches(capacity)
        except (OSError, ValueError) as error:
            case.add_evidence(phase + '-capacity-error', {'problem': str(error)})
            capacity_matches = False
        case.check(phase + '-capacity-page-rounded', capacity_matches)
        try:
            [session] = self.read('engine')['sessions']
            process = session['process']
            if (not self.native_session_matches(session, mount, 'dragonfly') or not isinstance(process, dict)
                    or type(process.get('pid')) is not int or process['pid'] <= 0):
                raise ValueError('The native gocryptfs process lacks the original session and mount')
            tool, _ = administrator_file(NATIVE_PROGRAM, self.native_sha256)
            result = case.operation(phase + '-native-process', [tool, 'process', str(process['pid'])],
                                    case.work, self.environment, timeout_seconds=15)
            if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
                raise ValueError('The native gocryptfs process query did not complete')
            observed = load_json(bounded_regular_file(result['log'], 4096))
            case.add_evidence(phase + '-engine', {'session': process, 'observed': observed})
            caller_matches = (gocryptfs_caller_process(process, observed, self.identity.uid)
                              and self.read('engine')['sessions'] == [session] and self.observe_mount() == mount)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            case.add_evidence(phase + '-engine-error', {'problem': str(error)})
            caller_matches = False
        case.check(phase + '-engine-caller-uid', caller_matches)

    @staticmethod
    def storage_restored(before, after):
        return before == after


def dragonfly_preferences_case(case, inputs, identity, state, owner, archive=None, *, assignments=()):
    expected = dragonfly_preferences_recipe(case.recipe['parameters']['backend'])
    if case.recipe['id'] == 'V02':
        expected = dragonfly_directory_lifecycle_recipe(case.recipe['parameters']['backend'],
                                                        case.recipe['parameters'].get('filesystem', 'hammer2'),
                                                        assigned=case.recipe['parameters'].get('assigned_partition', False))
    elif case.recipe['id'] == 'Y04':
        expected = dragonfly_go_backing_recipe(case.recipe['parameters'].get('filesystem', 'hammer2'))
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
    partition = expected['parameters'].get('assigned_partition')
    assignment = dragonfly_plain_assignment(case, assignments) if partition else None
    crypto = offline_cryfs_crypto(case, inputs) if expected['id'] == 'V09' and expected['parameters']['backend'] == 'cryfs' else None
    lifecycle = DragonFlyPreferences(case, inputs, identity, state, owner, crypto, assignment=assignment)
    if partition:
        # The partition guard checks native device-mapper consumers before format.
        prepare_mapper(case, identity, lifecycle.environment)
    return run_bsd_directory_case(lifecycle, archive)
