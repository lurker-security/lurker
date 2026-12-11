"""Run V01 through the native Mac VeraCrypt guardian and UFS2 drivers."""

import os
import stat

from .catalog import assertion
from .installed_helper import installed_package_unchanged
from .linux_ufs2_identity import decode_ufs2_superblock
from .linux_userspace_file import decode_raw_btrfs
from .linux_xfs_identity import decode_xfs_superblock
from .macos_guardian_case import ROUTES as GUARDIAN_ROUTES, MacGuardianLifecycle, macos_guardian_recipe
from .macos_guardian_evidence import verified_macos_fuse_mount
from .macos_image_case import admit_image_case
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .macos_ufs_rename import MacUfsRenameLifecycle, macos_ufs_rename_recipe
from .mount_probe import case_mount_probe
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-veracrypt-storage'
FILESYSTEMS = (*GUARDIAN_ROUTES, 'ufs2')


def macos_veracrypt_storage_recipe(filesystem):
    if filesystem not in FILESYSTEMS:
        raise ValueError('Mac V01 VeraCrypt requires an assigned native filesystem')
    base = macos_ufs_rename_recipe() if filesystem == 'ufs2' else macos_guardian_recipe(filesystem)
    checks = base['assertions'][:7]
    checks.insert(2, assertion('pinned-inputs-match'))
    checks.extend(macos_storage_assertions())
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return base | {'id': 'V01', 'key': f'macos/V01/veracrypt/{filesystem}/inner/file/login-user/cli/passphrase/aes/default',
                   'operation': OPERATION, 'timeout_seconds': 1800, 'assertions': checks,
                   'parameters': base['parameters'] | {'inputs': storage_sources()}}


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
    original = None
    for phase in PHASES:
        backend = 'veracrypt' if phase == 'write' else 'auto'
        lifecycle.terminal(phase, 'mount', [str(lifecycle.source), lifecycle.mountpoint], passphrase, backend=backend)
        lifecycle.volume = lifecycle.observe(phase + '-mounted')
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
    installed = installed_package_unchanged(lifecycle.package)
    case.add_evidence('installed-source-final', installed)
    case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


class MacGuardianStorage(MacGuardianLifecycle):
    exercise = exercise_veracrypt_storage


class MacUfsStorage(MacUfsRenameLifecycle):
    exercise = exercise_veracrypt_storage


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
    lifecycle = (MacUfsStorage(case, inputs, state, identity) if filesystem == 'ufs2'
                 else MacGuardianStorage(case, inputs, state, identity, filesystem))
    lifecycle.admin, lifecycle.owner, lifecycle.package, lifecycle.sudo = admin, owner, state, identity.sudo
    lifecycle.mount_parent = lifecycle.source.parent / 'plain'
    lifecycle.mountpoint = str(lifecycle.mount_parent / 'mount')
    lifecycle.payload_inputs = prepare_storage_case_inputs(case, archive)
    lifecycle.run()
