"""Verify DragonFly folder lifecycles through the installed CLI and helper."""

import os
from pathlib import Path
import platform
import signal
import stat

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_lifecycle import PHASES
from lurker_lab.suites.directories.directory_payload import directory_payload_actions
from lurker_lab.suites.directories.directory_payload_case import execute_directory_payload
from .dragonfly_folder_fault import released_folder_fault_matches, observe_folder_fault
from .dragonfly_folder_roles import NATIVE_PROGRAM, observe_dragonfly_folder_roles
from .dragonfly_preferences import DragonFlyPreferences, dragonfly_preferences_recipe
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'dragonfly-folder-lifecycle'
HELPER = '/usr/local/bin/lurker-helper'
CRYFS = '/usr/local/libexec/lurker/backends/cryfs'
CRYFS_PROVENANCE = '/usr/local/share/lurker/provenance/cryfs.json'
CRYFS_RUNTIME = {'privilege': 'root', 'source_kind': 'directory', 'allocator': 'upstream'}
FOLDER_VARIANTS = ('helper-lifecycle', 'worker-loss', 'monitor-loss')


def dragonfly_folder_lifecycle_recipe(backend, variant='helper-lifecycle'):
    if variant not in FOLDER_VARIANTS:
        raise ValueError('DragonFly Y06 requires one folder lifecycle variant')
    return dragonfly_folder_recipe(backend, variant, helper=True)


def dragonfly_worker_loss_recipe(backend):
    return dragonfly_folder_recipe(backend, 'worker-loss', helper=False)


def dragonfly_folder_recipe(backend, variant, *, helper):
    base = dragonfly_preferences_recipe(backend)
    identifier = 'Y06' if helper else 'R03'
    key = base['key'].replace('/R02/', '/' + identifier + '/')
    if helper:
        key = key.replace('/cli/', '/helper/').replace('/default', '/' + variant)
    role = None if variant == 'helper-lifecycle' else variant.removesuffix('-loss')
    parameters = {'backend': backend, 'inputs': storage_sources()}
    if role is not None:
        parameters['fault_role'] = role
    checks = [assertion('installed-artifact-match')]
    if helper:
        checks.append(assertion('installed-helper-admitted'))
    if backend == 'cryfs':
        checks.append(assertion('cryfs-upstream-allocator-provenance'))
    checks.extend(assertion(name) for name in ('pinned-inputs-match', 'native-inventory-readable', 'plain-hammer2-backing'))
    checks.extend(folder_open_checks('create', helper))
    checks.append(assertion('ciphertext-directory-owned'))
    for phase in PHASES:
        checks.extend(folder_open_checks(phase, helper))
        checks.append(assertion(phase + '-native-roles-match'))
        checks.extend(assertion(phase + '-payload-' + action) for action in directory_payload_actions(phase))
        checks.append(assertion(phase + '-volume-before-close'))
        if phase == 'write' and role:
            checks.extend(assertion(name) for name in ('fault-target-exited', 'fault-close-reported', 'fault-session-removed'))
        else:
            checks.append(assertion(phase + '-close-helper-ok') if helper else assertion(phase + '-close-exit', 0))
            checks.append(assertion(phase + '-detached'))
    checks.extend(assertion(name) for name in ('plain-hammer2-retired', 'native-inventory-restored', 'cleanup-complete'))
    return base | {'id': identifier, 'key': key, 'suite': 'platform' if helper else 'regression', 'operation': OPERATION,
                   'parameters': parameters, 'assertions': checks}


def folder_open_checks(label, helper):
    if helper:
        return [assertion(label + '-helper-ok')]
    return [assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0)]


class DragonFlyFolderLifecycle(DragonFlyPreferences):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        files = state['installed']['files']
        self.uses_helper = case.recipe['id'] == 'Y06'
        self.native_sha256 = files[NATIVE_PROGRAM.lstrip('/')]['sha256']
        self.fault_role = case.recipe['parameters'].get('fault_role')
        self.fault_mount = None
        self.fault_close_attempted = False
        if self.uses_helper:
            self.helper_sha256 = files[HELPER.lstrip('/')]['sha256']
            path, digest = administrator_file(HELPER, self.helper_sha256)
            case.add_evidence('installed-helper', {'path': path, 'sha256': digest})
            case.check('installed-helper-admitted', path == HELPER and os.access(path, os.X_OK))
        if self.backend == 'cryfs':
            path, _ = administrator_file(CRYFS_PROVENANCE, files[CRYFS_PROVENANCE.lstrip('/')]['sha256'])
            record = load_json(bounded_regular_file(path, 65536))
            case.add_evidence('cryfs-runtime-provenance', {'runtime': record.get('runtime'), 'engine_sha256': record.get('sha256')})
            case.check('cryfs-upstream-allocator-provenance', record.get('backend') == 'cryfs' and record.get('runtime') == CRYFS_RUNTIME
                       and record.get('sha256') == files[CRYFS.lstrip('/')]['sha256'])

    def helper_action(self, label, action, *, cleanup=False, **fields):
        path, _ = administrator_file(HELPER, self.helper_sha256)
        if path != HELPER:
            raise ValueError('DragonFly folder helper differs from the admitted executable')
        request = {'action': action, 'privilege_mode': 'privileged', 'volume_type': self.backend, **fields}
        run = self.case.cleanup_private_json_operation if cleanup else self.case.private_json_operation
        return run(label, [path, 'run'], self.case.work, self.environment, self.inputs, request, timeout_seconds=150)

    def check_helper_action(self, label, action, *, accepted=True, **fields):
        result = self.helper_action(label, action, **fields)
        response = result['response']
        check = label + '-helper-ok' if accepted else 'fault-close-reported'
        self.case.check(check, result['status'] == 'completed' and result['exit'] == 0
                        and result['protocol_valid'] is True and not self.case.retained
                        and response['ok'] is accepted and response['error_absent'] is accepted
                        and response['response_valid'] is True and response['stderr_empty'] is True,
                        log=result['published_log'], failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')

    def create_vault(self, secret):
        if not self.uses_helper:
            return super().create_vault(secret)
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.check_helper_action('create', 'create', target=str(self.vault), source_kind='directory',
                                 cipher='aes', force=False, passphrase=secret.decode('ascii'))
        self.cipher = mount_root_metadata(self.vault.lstat())
        self.case.check('ciphertext-directory-owned', stat.S_ISDIR(self.cipher['mode'])
                        and self.cipher['uid'] == self.identity.uid and self.cipher['device'] == self.backing['directory']['device'])
        self.prepare_mountpoint()

    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            if self.uses_helper:
                self.check_helper_action(phase, 'mount', source=str(self.vault), mountpoint=str(self.point),
                                         passphrase=secret.decode('ascii'))
            else:
                self.reopen = phase != 'write'
                self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                mount = self.observe_mount()
                roles = observe_dragonfly_folder_roles(self, phase, mount, self.native_sha256)
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-roles-error', {'problem': str(error)})
                roles = False
            case.check(phase + '-native-roles-match', roles)
            execute_directory_payload(self, phase, mount)
            case.check(phase + '-volume-before-close', self.observe_mount() == mount
                       and self.backing_action('observe', phase + '-backing') == self.backing)
            if phase == 'write' and self.fault_role:
                self.exercise_fault(mount)
            else:
                if self.uses_helper:
                    self.check_helper_action(phase + '-close', 'unmount', target=str(self.point))
                else:
                    case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
                case.check(phase + '-detached', not os.path.ismount(self.point) and not self.session_remains())

    def close_fault_through_cli(self, *, cleanup=False):
        command = self.case.cleanup_operation if cleanup else self.case.operation
        return command('fault-close-cli', self.cli_argv('unmount', [self.vault]),
                       self.case.work, self.environment, timeout_seconds=150)

    def exercise_fault(self, mount):
        case = self.case
        self.fault_mount = mount
        try:
            interrupted = observe_folder_fault(self, 'fault-interrupt', 'interrupt', self.fault_role, mount)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('fault-interrupt-error', {'problem': str(error)})
            interrupted = {}
        self.interrupted = interrupted
        case.check('fault-target-exited', interrupted.get('exited') is True)
        self.fault_close_attempted = True
        if self.uses_helper:
            self.check_helper_action('fault-close', 'unmount', accepted=False, target=str(self.point))
        else:
            result = self.close_fault_through_cli()
            reported = False
            if result['status'] == 'completed' and result['exit'] == 1 and not case.retained:
                output = bounded_regular_file(result['log'], 65536)
                reported = (b'Backend did not confirm a clean close' in output
                            and f'signal Some({int(signal.SIGKILL)})'.encode() in output)
            case.check('fault-close-reported', reported, exit_value=result['exit'], log=result['published_log'],
                       failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')
        try:
            released = observe_folder_fault(self, 'fault-release', 'released', self.fault_role, mount)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence('fault-release-error', {'problem': str(error)})
            released = {}
        case.check('fault-session-removed', released_folder_fault_matches(interrupted, released))
        self.fault_mount = None

    def cleanup(self, before):
        # Query the cached mount state against the original mount before any
        # descriptor access. A dead FUSE worker can leave the old path blocked.
        if self.fault_mount is not None:
            if self.case.retained:
                return False, False
            try:
                if not self.fault_close_attempted:
                    if self.uses_helper:
                        result = self.helper_action('fault-close', 'unmount', cleanup=True, target=str(self.point))
                        accepted = result['protocol_valid'] is True and result['response']['ok'] is True
                    else:
                        result = self.close_fault_through_cli(cleanup=True)
                        accepted = True
                    if not self.case.retained and accepted and result['status'] == 'completed' and result['exit'] == 0:
                        return super().cleanup(before)
                released = observe_folder_fault(self, 'cleanup-fault-release', 'released',
                                                self.fault_role, self.fault_mount, cleanup=True)
                if released.get('released') is not True:
                    return False, False
            except (OSError, ValueError, KeyError, TypeError) as error:
                self.case.add_evidence('fault-cleanup-error', {'problem': str(error)})
                return False, False
        return super().cleanup(before)


def dragonfly_folder_lifecycle_case(case, inputs, identity, state, owner, archive):
    parameters = case.recipe['parameters']
    variant = parameters['fault_role'] + '-loss' if 'fault_role' in parameters else 'helper-lifecycle'
    expected = (dragonfly_worker_loss_recipe(parameters['backend']) if case.recipe['id'] == 'R03'
                else dragonfly_folder_lifecycle_recipe(parameters['backend'], variant))
    if (platform.system() != 'DragonFly' or identity.system != 'DragonFly' or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key'] or not isinstance(owner, dict)
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('DragonFly folder lifecycle requires the assigned login, host lock and case')
    lifecycle = DragonFlyFolderLifecycle(case, inputs, identity, state, owner)
    prepare_storage_case_inputs(case, archive)
    lifecycle.run()
