"""Verify a directory vault on its original Btrfs backing after a normal reboot."""

import hashlib
import os
from pathlib import Path
import platform
import secrets

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.directories.directory_lifecycle import exercise_directory_lifecycle
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_directory_access import directory_access_and_features
from .linux_directory_lifecycle import LinuxDirectoryLifecycle, linux_directory_lifecycle_recipe
from .linux_plain_btrfs import plain_mount_row, same_plain_btrfs
from .linux_reboot_case import begin_storage_reboot_case
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'linux-directory-reboot'


def linux_directory_reboot_recipe(host, backend):
    recipe = linux_directory_lifecycle_recipe(host, backend)
    return directory_reboot_recipe(recipe, OPERATION, 'btrfs')


def directory_reboot_recipe(recipe, operation, filesystem):
    recipe.update(id='V10', key=recipe['key'].replace('/V02/', '/V10/'), operation=operation, timeout_seconds=2400)
    checks = []
    for step in recipe['assertions']:
        name = step['id']
        if name.startswith('namespace-') or name in {'append-close-exit', 'append-detached'}:
            continue
        if name == 'append-volume-before-close':
            checks.extend(assertion(check) for check in (
                'append-volume-before-reboot', 'open-fixture-ready-for-reboot', 'normal-reboot-confirmed',
                'reboot-installed-artifact-match', 'original-reboot-resources-released', 'original-ciphertext-directory'))
        else:
            if name == f'plain-{filesystem}-retired':
                checks.append(assertion('installed-source-unchanged'))
            checks.append(step)
    recipe['assertions'] = checks
    return recipe


def observe_access(lifecycle, mount):
    directory_access_and_features(lifecycle, mount, lifecycle.unrelated)


class LinuxDirectoryReboot(LinuxDirectoryLifecycle):
    reboot_backing = True

    def prepare_mountpoint(self):
        super().prepare_mountpoint()
        self.underlay = mount_root_metadata(self.point.lstat())
        self.underlay_fsid = os.statvfs(self.point).f_fsid

    def reopen_backing(self, checkpoint):
        case = self.case
        step = 'original-reboot-resources-released'
        try:
            current = mount_root_metadata(self.point.lstat())
            if (plain_mount_row(str(self.point)) is not None or os.statvfs(self.point).f_fsid != checkpoint['underlay_fsid']
                    or current != checkpoint['underlay'] | {'device': current['device']}):
                raise ValueError('The old plaintext mount or a different underlay remains')
            remounted = self.backing_action('reopen', 'reboot-reopen-backing')
            release = remounted['previous_release']
            self.backing = {name: value for name, value in remounted.items() if name != 'previous_release'}
            proved = (remounted['status'] == 'ready' and remounted['boot'] == self.identity.boot
                      and release['kernel_loops'] == release['process_references'] == 0
                      and same_plain_btrfs(checkpoint['backing'], self.backing))
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('reboot-reopen-error', {'problem': str(error)})
            proved = False
        case.check(step, proved)
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.cipher = mount_root_metadata(self.vault.lstat())
        expected = checkpoint['cipher'] | {'device': self.backing['directory']['device']}
        case.add_evidence('original-ciphertext-directory', {'expected': expected, 'observed': self.cipher})
        case.check('original-ciphertext-directory', self.cipher == expected)


def linux_directory_reboot_case(case, context):
    identity = context['identity']
    expected = linux_directory_reboot_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory reboot requires its original Linux login and recipe')
    return run_directory_reboot_case(case, context, LinuxDirectoryReboot, observe_access)


def run_directory_reboot_case(case, context, lifecycle_type, access_observations):
    inputs, identity, state, owner = (context[name] for name in ('inputs', 'identity', 'state', 'lock'))
    after_reboot = begin_storage_reboot_case(case, context)
    lifecycle = lifecycle_type(case, inputs, identity, state, owner, after_reboot=after_reboot)
    if not after_reboot:
        prepare_storage_case_inputs(case, context['archive'])
    label = 'reboot-directory-storage-before' if after_reboot else 'directory-storage-before'
    _, before = capture_storage(case, inputs, identity, lifecycle.environment, label)
    if not after_reboot:
        if before.get('valid') is not True:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', True)
    waiting = False
    secret_path = case.work / 'reboot-credential'
    try:
        if not after_reboot:
            lifecycle.prepare_backing()
            secret = secrets.token_urlsafe(24).encode('ascii')
            exercise_directory_lifecycle(lifecycle, secret, access_observations, reboot=True)
            case.check('open-fixture-ready-for-reboot', lifecycle.backing['boot'] == identity.boot)
            atomic_bytes(secret_path, secret)
            checkpoint = {'backing': lifecycle.backing, 'underlay': lifecycle.underlay, 'cipher': lifecycle.cipher,
                          'underlay_fsid': lifecycle.underlay_fsid,
                          'credential_sha256': hashlib.sha256(secret).hexdigest()}
            waiting = True
            raise RebootCasePending(checkpoint)
        checkpoint = context['reboot_checkpoint']
        secret = regular_bytes(case.work, secret_path.name)
        if hashlib.sha256(secret).hexdigest() != checkpoint['credential_sha256']:
            raise ValueError('Directory reboot credential differs from the original case')
        if before.get('valid') is not True:
            case.check('original-reboot-resources-released', False)
        lifecycle.reopen_backing(checkpoint)
        exercise_directory_lifecycle(lifecycle, secret, access_observations, resumed=True)
        installed = installed_package_unchanged(state)
        case.add_evidence('reboot-directory-installed-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if not waiting and case.cleanup != 'not-needed':
            retired, stable = lifecycle.finish_cleanup(before)
            if case.cleanup == 'clean':
                secret_path.unlink(missing_ok=True)
    case.check(f'plain-{lifecycle.filesystem}-retired', retired)
    case.check('native-inventory-restored', stable)
    case.check('cleanup-complete', case.cleanup == 'clean')
