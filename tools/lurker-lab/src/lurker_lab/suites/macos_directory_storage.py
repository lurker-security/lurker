"""Run V02 on a plain APFS image and an installed local FSKit folder vault."""

import stat

from .catalog import assertion, key_for
from .installed_helper import installed_package_unchanged
from .macos_guardian_evidence import mount_record
from .macos_image_case import admit_image_case
from .macos_plain_apfs import MacPlainAPFSImage
from .macos_preferences import MacPreferencesLifecycle
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .mount_probe import case_mount_probe
from .payload_spec import storage_sources
from .private_cleanup import cleanup_private_trees
from .qualification_scope import DIRECTORY_ENGINES
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-directory-storage'


def macos_directory_storage_recipe(backend):
    if backend not in DIRECTORY_ENGINES:
        raise ValueError('Mac V02 requires an assigned native directory engine')
    checks = [assertion('installed-artifact-match'), assertion('pinned-inputs-match'), assertion('native-inventory-readable'),
              assertion('plain-apfs-image-admitted'), assertion('create-terminal-protocol'), assertion('create-exit', 0),
              assertion('ciphertext-directory-owned')]
    checks.extend(macos_storage_assertions())
    checks.extend((assertion('apfs-backing-retired'), assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': f'macos/V02/{backend}/apfs/backing/file-backed-dir/mixed/cli/passphrase/none/default',
            'host': 'macos', 'id': 'V02', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': 'apfs', 'volume_encrypted': False, 'happy_only': True,
                           'inputs': storage_sources()}, 'assertions': checks}


class MacDirectoryStorage(MacPreferencesLifecycle):
    def __init__(self, case, inputs, identity, state, owner, archive):
        super().__init__(case, inputs, identity, state, case.recipe['parameters']['backend'])
        self.image = MacPlainAPFSImage(self, self.source.parent)
        self.mount_parent = self.source.parent / 'plain'
        self.mountpoint = str(self.mount_parent / 'mount')
        self.owner, self.package, self.sudo = owner, state, identity.sudo
        try:
            self.admin = administrator_python()
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-mac-administrator-python'})
        self.payload_inputs = prepare_storage_case_inputs(case, archive)

    def observe(self, label, *, cleanup=False):
        self.image.observe(label + '-backing', cleanup=cleanup)
        return super().observe(label, cleanup=cleanup)

    def plaintext_closed(self, label):
        table = self.mounts(label + '-mount-table')
        return (mount_record(table, self.mountpoint) is None and sorted(table.splitlines()) == self.backing_mounts
                and self.image.observe(label + '-backing') == self.image.original)

    def retire(self, label, *, cleanup=False):
        table = self.mounts(label + '-mounts-before', cleanup=cleanup)
        if mount_record(table, self.mountpoint) is not None:
            return False
        return (self.image.retire(label, cleanup=cleanup)
                and sorted(self.mounts(label + '-mounts-after', cleanup=cleanup).splitlines()) == self.initial_mounts)

    def cleanup(self):
        try:
            if self.case.retained:
                return {'clean': False, 'problem': 'retained-command'}
            if self.initial_mounts is not None:
                table = self.mounts('apfs-cleanup-mounts', cleanup=True)
                if mount_record(table, self.mountpoint) is not None:
                    if self.volume is None or self.observe('apfs-cleanup-owned-mount', cleanup=True) != self.volume:
                        return {'clean': False, 'problem': 'plaintext FSKit ownership unresolved'}
                    self.native('apfs-cleanup-close-vault', self.close_arguments(), cleanup=True)
                if not self.retire('apfs-cleanup-backing', cleanup=True):
                    return {'clean': False, 'problem': 'plain APFS backing release unresolved'}
            return cleanup_private_trees(self.case)
        except (OSError, ValueError, TypeError, KeyError) as error:
            return {'clean': False, 'problem': str(error)}

    def exercise(self, passphrase):
        case = self.case
        self.initial_mounts = sorted(self.mounts('apfs-directory-before').splitlines())
        self.compiled, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        attached = self.image.attach()
        self.backing_mounts = sorted(self.mounts('apfs-directory-backing-mounted').splitlines())
        self.source = self.image.directory / 'vault'
        self.backing = self.backing_identity()
        case.check('plain-apfs-image-admitted', self.backing['device'] == attached['directory']['device'])
        self.mount_parent.mkdir(mode=0o700)
        self.mount_parent.joinpath('mount').mkdir(mode=0o700)
        self.terminal('create', 'create', [str(self.source)], passphrase)
        cipher = self.source.lstat()
        case.check('ciphertext-directory-owned', stat.S_ISDIR(cipher.st_mode) and cipher.st_uid == self.identity.uid
                   and cipher.st_dev == self.backing['device'])
        self.source_identity = (cipher.st_dev, cipher.st_ino)
        for phase in PHASES:
            backend = self.backend if phase == 'write' else 'auto'
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase, backend=backend)
            self.volume = self.observe(phase + '-mounted')
            case.check(phase + '-original-native-mount', True)
            verify_macos_storage_workload(self, phase, self.volume, compiled=self.compiled)
            if phase == 'write':
                verify_macos_storage_workload(self, 'namespace', self.volume, compiled=self.compiled)
            if phase == 'verify':
                verify_macos_storage_access(self, self.volume, self.probe)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-detached', self.plaintext_closed(phase + '-closed'))
            self.volume = None
        case.check('apfs-backing-retired', self.retire('apfs-directory-retired'))
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


def macos_directory_storage_case(case, inputs, identity, state, archive, owner):
    admit_image_case(case, identity, macos_directory_storage_recipe(case.recipe['parameters']['backend']))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac directory storage requires the active case host lock')
    MacDirectoryStorage(case, inputs, identity, state, owner, archive).run()
