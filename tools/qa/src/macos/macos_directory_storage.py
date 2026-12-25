"""Run V02 on a plain native image and an installed local FSKit folder vault."""

import stat

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_backing import DRIVERS
from .macos_directory_case import MacDirectoryLifecycle, macos_directory_fixture
from .macos_guardian_evidence import mount_record
from .macos_image_case import admit_image_case
from .macos_plain_apfs import MacPlainAPFSImage
from .macos_plain_ntfs import MacPlainNTFSImage
from .macos_plain_zfs import MacPlainZFSImage
from .macos_preferences import MacPreferencesLifecycle
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-directory-storage'
NATIVE_IMAGES = {'apfs': MacPlainAPFSImage, 'ntfs': MacPlainNTFSImage, 'zfs': MacPlainZFSImage}
FILESYSTEMS = (*NATIVE_IMAGES, *DRIVERS)


def macos_directory_storage_recipe(backend, filesystem='apfs'):
    if backend not in DIRECTORY_ENGINES or filesystem not in FILESYSTEMS:
        raise ValueError('Mac V02 requires an assigned native directory engine and filesystem')
    if filesystem in NATIVE_IMAGES:
        checks = [assertion('installed-artifact-match'), assertion('pinned-inputs-match'), assertion('native-inventory-readable'),
                  assertion(f'plain-{filesystem}-image-admitted'), assertion('create-terminal-protocol'), assertion('create-exit', 0),
                  assertion('ciphertext-directory-owned')]
        retire = f'{filesystem}-backing-retired'
    else:
        base = macos_directory_fixture(backend, 'V02', OPERATION, filesystem=filesystem)
        checks = base['assertions']
        retire = 'backing-driver-retired'
    checks.extend(macos_storage_assertions())
    checks.extend((assertion(retire), assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': f'macos/V02/{backend}/{filesystem}/backing/file-backed-dir/mixed/cli/passphrase/none/default',
            'host': 'macos', 'id': 'V02', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'volume_encrypted': False,
                           'inputs': storage_sources()}, 'assertions': checks}


def prepare_directory_access(lifecycle, identity, owner, state):
    lifecycle.identity, lifecycle.owner, lifecycle.package = identity, owner, state
    lifecycle.sudo = identity.sudo
    lifecycle.mount_parent = lifecycle.source.parent / 'plain'
    lifecycle.mountpoint = str(lifecycle.mount_parent / 'mount')
    if lifecycle.case.recipe['id'] != 'V02':
        return
    try:
        lifecycle.admin = administrator_python()
    except (OSError, ValueError):
        lifecycle.case.block('setup', {'capability': 'native-mac-administrator-python'})


def run_directory_storage(lifecycle, source, passphrase):
    case = lifecycle.case
    for phase in PHASES:
        backend = lifecycle.backend if phase == 'write' else 'auto'
        lifecycle.terminal(phase, 'mount', [str(source), lifecycle.mountpoint], passphrase, backend=backend)
        lifecycle.volume = lifecycle.observe(phase + '-mounted')
        case.check(phase + '-original-native-mount', True)
        verify_macos_storage_workload(lifecycle, phase, lifecycle.volume, compiled=lifecycle.compiled)
        if phase == 'write':
            verify_macos_storage_workload(lifecycle, 'namespace', lifecycle.volume, compiled=lifecycle.compiled)
        if phase == 'verify':
            verify_macos_storage_access(lifecycle, lifecycle.volume, lifecycle.probe)
        lifecycle.close(phase + '-close', phase + '-volume-before-close')
        case.check(phase + '-detached', lifecycle.plaintext_closed(phase + '-closed'))
        lifecycle.volume = None


def check_installed_directory_source(lifecycle):
    installed = installed_package_unchanged(lifecycle.package)
    lifecycle.case.add_evidence('installed-source-final', installed)
    lifecycle.case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


class MacDirectoryImage(MacPreferencesLifecycle):
    def __init__(self, case, inputs, identity, state):
        super().__init__(case, inputs, identity, state, case.recipe['parameters']['backend'])
        self.filesystem = case.recipe['parameters']['filesystem']
        self.image = NATIVE_IMAGES[self.filesystem](self, self.source.parent)
        self.mount_parent = self.source.parent / 'plain'
        self.mountpoint = str(self.mount_parent / 'mount')

    def observe(self, label, *, cleanup=False):
        self.image.observe(label + '-backing', cleanup=cleanup)
        return super().observe(label, cleanup=cleanup)

    def plaintext_closed(self, label, *, cleanup=False):
        table = self.mounts(label + '-mount-table', cleanup=cleanup)
        return (mount_record(table, self.mountpoint) is None and sorted(table.splitlines()) == self.backing_mounts
                and self.image.observe(label + '-backing', cleanup=cleanup) == self.image.original
                and (cleanup or self.session_released()))

    def closed(self, label, *, cleanup=False):
        return self.plaintext_closed(label, cleanup=cleanup)

    def retire(self, label, *, cleanup=False):
        table = self.mounts(label + '-mounts-before', cleanup=cleanup)
        if mount_record(table, self.mountpoint) is not None or not self.session_released():
            return False
        return (self.image.retire(label, cleanup=cleanup)
                and sorted(self.mounts(label + '-mounts-after', cleanup=cleanup).splitlines()) == self.initial_mounts)

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.initial_mounts is not None:
                label = f'{self.filesystem}-cleanup'
                table = self.mounts(label + '-mounts', cleanup=True)
                if mount_record(table, self.mountpoint) is not None:
                    if self.volume is None or self.observe(label + '-owned-mount', cleanup=True) != self.volume:
                        return {'clean': False, 'problem': 'plaintext FSKit ownership unresolved'}
                    self.native(label + '-close-vault', self.close_arguments(), cleanup=True)
                if (self.case.status == 'FAIL' and self.backend == 'cryptomator' and self.source_identity is not None
                        and not self.restore_detached_fence()):
                    return {'clean': False, 'problem': 'directory storage fence restoration is unresolved'}
                if not self.retire(label + '-backing', cleanup=True):
                    return {'clean': False, 'problem': 'plain native backing release unresolved'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def prepare_image_prerequisites(self):
        if self.filesystem in ('ntfs', 'zfs'):
            self.image.check_prerequisites()

    def prepare_backing(self):
        case = self.case
        label = f'{self.filesystem}-directory'
        self.initial_mounts = sorted(self.mounts(label + '-before').splitlines())
        self.compiled, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        attached = self.image.attach()
        self.backing_mounts = sorted(self.mounts(label + '-backing-mounted').splitlines())
        self.source = self.image.directory / 'vault'
        self.backing = self.backing_identity()
        case.check(f'plain-{self.filesystem}-image-admitted', self.backing['device'] == attached['directory']['device'])
        self.mount_parent.mkdir(mode=0o700)
        self.mount_parent.joinpath('mount').mkdir(mode=0o700)

    def create_directory(self, passphrase):
        case = self.case
        self.terminal('create', 'create', [str(self.source)], passphrase)
        cipher = self.source.lstat()
        case.check('ciphertext-directory-owned', stat.S_ISDIR(cipher.st_mode) and cipher.st_uid == self.identity.uid
                   and cipher.st_dev == self.backing['device'])
        self.source_identity = (cipher.st_dev, cipher.st_ino)


class MacDirectoryStorage(MacDirectoryImage):
    def __init__(self, case, inputs, identity, state, owner, archive):
        super().__init__(case, inputs, identity, state)
        prepare_directory_access(self, identity, owner, state)
        self.prepare_payload(archive)

    def prepare_payload(self, archive):
        self.payload_inputs = prepare_storage_case_inputs(self.case, archive)

    def workload(self, passphrase):
        run_directory_storage(self, self.source, passphrase)

    def exercise(self, passphrase):
        case = self.case
        label = f'{self.filesystem}-directory'
        self.prepare_backing()
        self.create_directory(passphrase)
        self.workload(passphrase)
        case.check(f'{self.filesystem}-backing-retired', self.retire(label + '-retired'))
        check_installed_directory_source(self)


class MacFuseDirectoryStorage(MacDirectoryLifecycle):
    def __init__(self, case, inputs, identity, state, owner, archive):
        super().__init__(case, inputs, state, case.recipe['parameters']['backend'], archive)
        prepare_directory_access(self, identity, owner, state)

    def plaintext_closed(self, label):
        table = self.mounts(label)
        return (mount_record(table, self.mountpoint) is None and sorted(table.splitlines()) == self.backing_mounts
                and self.ensure_backing(table) == self.backing_mount and self.session_released())

    def exercise(self, passphrase):
        self.mount_parent.mkdir(mode=0o700)
        self.create_backed_vault(passphrase)
        self.backing_mounts = sorted(self.mounts('directory-storage-backing-mounted').splitlines())
        run_directory_storage(self, self.vault, passphrase)
        self.case.check('backing-driver-retired', self.retire_backing('directory-retire'))
        check_installed_directory_source(self)


def macos_directory_storage_case(case, inputs, identity, state, archive, owner):
    if case.recipe['id'] in ('R03', 'C07'):
        from .macos_worker_loss import worker_loss_case
        return worker_loss_case(case, inputs, identity, state, owner, archive)
    parameters = case.recipe['parameters']
    filesystem = parameters['filesystem']
    admit_image_case(case, identity, macos_directory_storage_recipe(parameters['backend'], filesystem))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac directory storage requires the active case host lock')
    lifecycle = MacDirectoryStorage if filesystem in NATIVE_IMAGES else MacFuseDirectoryStorage
    lifecycle(case, inputs, identity, state, owner, archive).run()
