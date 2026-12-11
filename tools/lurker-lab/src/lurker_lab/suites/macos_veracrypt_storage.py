"""Run V01 through the admitted native Mac VeraCrypt file routes."""

import os
from pathlib import Path
import stat

from .catalog import assertion
from .installed_helper import installed_package_unchanged
from .linux_ufs2_identity import decode_ufs2_superblock
from .linux_userspace_file import decode_raw_btrfs
from .linux_xfs_identity import decode_xfs_superblock
from .macos_guardian_case import ROUTES as GUARDIAN_ROUTES, MacGuardianLifecycle, macos_guardian_recipe
from .macos_guardian_evidence import verified_macos_fuse_mount
from .macos_image_case import admit_image_case, image_identity
from .macos_image_evidence import NATIVE_DOS_MOUNTS
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .macos_ufs_rename import MacUfsRenameLifecycle, macos_ufs_rename_recipe
from .macos_veracrypt_profile import MacVeraCryptProfile, macos_veracrypt_profile_recipe
from .mount_probe import case_mount_probe
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs
from .storage_source_digest import VERACRYPT_FILE_BYTES


OPERATION = 'macos-veracrypt-storage'
FILESYSTEMS = (*GUARDIAN_ROUTES, 'ufs2', *NATIVE_DOS_MOUNTS)


def macos_veracrypt_storage_recipe(filesystem):
    if filesystem not in FILESYSTEMS:
        raise ValueError('Mac V01 VeraCrypt requires an assigned native filesystem')
    native_dos = filesystem in NATIVE_DOS_MOUNTS
    if native_dos:
        base = macos_veracrypt_profile_recipe('aes', 'passphrase')
        parameters = {'backend': 'veracrypt', 'filesystem': filesystem, 'size_gb': '0.5',
                      'image_mib': VERACRYPT_FILE_BYTES // 1024**2, 'volume_encrypted': False}
    else:
        base = macos_ufs_rename_recipe() if filesystem == 'ufs2' else macos_guardian_recipe(filesystem)
        parameters = base['parameters']
    checks = base['assertions'][:7]
    checks.insert(1 if native_dos else 2, assertion('pinned-inputs-match'))
    checks.extend(macos_storage_assertions(filesystem=filesystem))
    if native_dos:
        checks.append(assertion('original-headers-preserved'))
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return base | {'id': 'V01', 'key': f'macos/V01/veracrypt/{filesystem}/inner/file/login-user/cli/passphrase/aes/default',
                   'operation': OPERATION, 'timeout_seconds': 1800, 'assertions': checks,
                   'parameters': parameters | {'inputs': storage_sources()}}


def veracrypt_provider_filesystem(volume, filesystem):
    path = volume['provider']
    identity = (*volume['provider_identity'], volume['provider_bytes'])

    def verify(info):
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino, info.st_size) != identity:
            raise ValueError('VeraCrypt plaintext provider no longer matches its admitted file identity')

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        verify(os.fstat(descriptor))
        if filesystem == 'btrfs':
            facts = decode_raw_btrfs(os.pread(descriptor, 4096, 65536), identity[2])
        elif filesystem == 'xfs':
            facts = decode_xfs_superblock(os.pread(descriptor, 512, 0), identity[2])
        elif filesystem == 'ufs2':
            facts = {'filesystem': 'ufs2', **decode_ufs2_superblock(os.pread(descriptor, 2048, 65536))}
        else:
            raise ValueError('Mac VeraCrypt provider has no assigned filesystem reader')
        verify(os.fstat(descriptor))
        verify(os.stat(path, follow_symlinks=False))
        return facts
    finally:
        os.close(descriptor)


def exercise_veracrypt_storage(lifecycle, passphrase):
    case = lifecycle.case
    lifecycle.mount_parent.mkdir(mode=0o700)
    compiled, probe = case_mount_probe(case, lifecycle.inputs.tools['cc'], lifecycle.environment)
    lifecycle.create_vault(passphrase)
    native_type = NATIVE_DOS_MOUNTS.get(lifecycle.filesystem)
    headers = lifecycle.header_digests() if native_type is not None else None
    original = None
    for phase in PHASES:
        backend = 'veracrypt' if phase == 'write' else 'auto'
        lifecycle.terminal(phase, 'mount', [str(lifecycle.source), lifecycle.mountpoint], passphrase, backend=backend)
        lifecycle.volume = lifecycle.observe(phase + '-mounted')
        if native_type is not None:
            mount = probe.read_mount(lifecycle.mountpoint)
            if (mount['source'] != '/dev/' + lifecycle.volume['device'] or mount['filesystem'] != native_type
                    or mount['readonly'] is not False):
                raise ValueError('the payload descriptor does not hold the verified native VeraCrypt volume')
            filesystem = {name: lifecycle.volume[name] for name in ('uuid', 'permissions')}
        else:
            mount = verified_macos_fuse_mount(probe, lifecycle.volume, lifecycle.mountpoint)
            filesystem = veracrypt_provider_filesystem(lifecycle.volume, lifecycle.filesystem)
        case.add_evidence(phase + '-filesystem-identity', filesystem)
        original = original or filesystem
        case.check(phase + '-original-native-mount', filesystem == original)
        verify_macos_storage_workload(lifecycle, phase, mount, compiled=compiled)
        if phase == 'write':
            verify_macos_storage_workload(lifecycle, 'namespace', mount, compiled=compiled)
        if phase == 'verify':
            verify_macos_storage_access(lifecycle, mount, probe)
        lifecycle.close(phase + '-close', phase + '-volume-before-close')
        case.check(phase + '-detached', lifecycle.detached(phase + '-after-close'))
        lifecycle.volume = None
    if headers is not None:
        after = lifecycle.header_digests()
        case.add_evidence('original-headers', {'before': headers, 'after': after})
        case.check('original-headers-preserved', after == headers)
    installed = installed_package_unchanged(lifecycle.package)
    case.add_evidence('installed-source-final', installed)
    case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


class MacGuardianStorage(MacGuardianLifecycle):
    exercise = exercise_veracrypt_storage


class MacUfsStorage(MacUfsRenameLifecycle):
    exercise = exercise_veracrypt_storage


class MacDosVeraCryptStorage(MacVeraCryptProfile):
    exercise = exercise_veracrypt_storage
    include_volume_uuid = True

    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state)
        self.filesystem = self.dos_filesystem = case.recipe['parameters']['filesystem']

    def create_vault(self, passphrase):
        parameters = self.case.recipe['parameters']
        self.baseline = self.listing('engine-before')
        self.case.check('engine-baseline-readable', not any(row['source'] == str(self.source)
                                                          or row.get('mount') == self.mountpoint for row in self.baseline))
        self.terminal('create', 'create', ['--cipher', 'aes', '--filesystem', self.filesystem, str(self.source),
                                         parameters['size_gb']], passphrase)
        self.source_identity = image_identity(self.source, self.identity.uid)
        self.case.check('private-vault-created', self.source.stat().st_size == VERACRYPT_FILE_BYTES)
        self.case.check('create-left-no-attachment', self.detached('after-create'))
        Path(self.mountpoint).mkdir(mode=0o700)


def macos_veracrypt_storage_case(case, inputs, identity, state, archive, owner):
    filesystem = case.recipe['parameters']['filesystem']
    admit_image_case(case, identity, macos_veracrypt_storage_recipe(filesystem))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac VeraCrypt storage requires the active case host lock')
    try:
        admin = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-mac-administrator-python'})
    if filesystem in NATIVE_DOS_MOUNTS:
        lifecycle = MacDosVeraCryptStorage(case, inputs, state)
    elif filesystem == 'ufs2':
        lifecycle = MacUfsStorage(case, inputs, state, identity)
    else:
        lifecycle = MacGuardianStorage(case, inputs, state, identity, filesystem)
    lifecycle.identity, lifecycle.owner, lifecycle.package = identity, owner, state
    lifecycle.admin, lifecycle.sudo = admin, identity.sudo
    lifecycle.mount_parent = lifecycle.source.parent / 'plain'
    lifecycle.mountpoint = str(lifecycle.mount_parent / 'mount')
    lifecycle.payload_inputs = prepare_storage_case_inputs(case, archive)
    lifecycle.run()
