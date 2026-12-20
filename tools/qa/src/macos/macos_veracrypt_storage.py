"""Run V01 through the admitted native Mac VeraCrypt file routes."""

from lurker_lab.suites.storage.storage_commands import cli_size
import os
from pathlib import Path
import stat

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_ufs2_identity import decode_ufs2_superblock
from lurker_lab.suites.linux.linux_userspace_file import decode_raw_btrfs
from lurker_lab.suites.linux.linux_xfs_identity import decode_xfs_superblock
from .macos_backing import exact_transport
from .macos_guardian_case import ROUTES as GUARDIAN_ROUTES, MacGuardianLifecycle, macos_guardian_recipe
from .macos_guardian_evidence import mount_record, private_session, registry_sessions, session_path, verified_macos_fuse_mount
from .macos_image_case import DISKUTIL, admit_image_case, image_identity
from .macos_image_evidence import NATIVE_DOS_MOUNTS, apfs_volume, image_topology, mounted_volume, owned_whole_image_device
from .macos_plain_ntfs import macos_ntfs_formatter, mounted_ntfs_volume, native_ntfs_boot_sector
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .macos_ufs_rename import MacUfsRenameLifecycle, macos_ufs_rename_recipe
from .macos_veracrypt_evidence import veracrypt_case_session
from .macos_veracrypt_profile import MacVeraCryptProfile, macos_veracrypt_profile_recipe
from .macos_zfs_vault import MacZFSVault
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_FILE_BYTES, VERACRYPT_HEADER_REGION


OPERATION = 'macos-veracrypt-storage'
NATIVE_MOUNTS = NATIVE_DOS_MOUNTS | {'apfs': 'apfs', 'ntfs': 'ntfs', 'zfs': 'zfs'}
FILESYSTEMS = (*GUARDIAN_ROUTES, 'ufs2', *NATIVE_MOUNTS)
VERACRYPT_PROVIDER_BYTES = VERACRYPT_FILE_BYTES - 2 * VERACRYPT_HEADER_REGION


def macos_veracrypt_storage_recipe(filesystem):
    if filesystem not in FILESYSTEMS:
        raise ValueError('Mac V01 VeraCrypt requires an assigned native filesystem')
    native = filesystem in NATIVE_MOUNTS
    if native:
        base = macos_veracrypt_profile_recipe('aes', 'passphrase')
        parameters = {'backend': 'veracrypt', 'filesystem': filesystem, 'size_gb': '0.5',
                      'image_mib': VERACRYPT_FILE_BYTES // 1024**2, 'volume_encrypted': False}
    else:
        base = macos_ufs_rename_recipe() if filesystem == 'ufs2' else macos_guardian_recipe(filesystem)
        parameters = base['parameters']
    checks = base['assertions'][:7]
    checks.insert(1 if native else 2, assertion('pinned-inputs-match'))
    if filesystem == 'ntfs':
        checks.insert(4, assertion('native-ntfs-tools-ready'))
    elif filesystem == 'zfs':
        checks.insert(4, assertion('native-openzfs-tools-ready'))
    checks.extend(macos_storage_assertions(filesystem=filesystem))
    if native:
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
    lifecycle.probe = probe
    lifecycle.create_vault(passphrase)
    native_type = NATIVE_MOUNTS.get(lifecycle.filesystem)
    headers = lifecycle.header_digests() if native_type is not None else None
    original = None
    for phase in PHASES:
        backend = 'veracrypt'
        lifecycle.terminal(phase, 'mount', [str(lifecycle.source), lifecycle.mountpoint], passphrase, backend=backend)
        lifecycle.volume = lifecycle.observe(phase + '-mounted')
        if native_type == 'zfs':
            mount, filesystem = (lifecycle.volume[name] for name in ('descriptor', 'filesystem'))
        elif native_type in ('apfs', 'ntfs'):
            mount = lifecycle.volume['descriptor']
            fields = ('uuid', 'encrypted', 'locked') if native_type == 'apfs' else ('uuid', 'permissions', 'boot')
            filesystem = {name: lifecycle.volume[name] for name in fields}
        elif native_type is not None:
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


class MacNativeVeraCryptStorage(MacVeraCryptProfile):
    exercise = exercise_veracrypt_storage
    include_volume_uuid = True

    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state)
        self.filesystem = self.dos_filesystem = case.recipe['parameters']['filesystem']

    def prepare_image_prerequisites(self):
        self.baseline = self.listing('engine-before')
        self.case.check('engine-baseline-readable', not any(row['source'] == str(self.source)
                                                          or row.get('mount') == self.mountpoint for row in self.baseline))
        if self.filesystem == 'ntfs':
            formatter, digest = macos_ntfs_formatter(self, 'ntfs-fskit')
            self.case.add_evidence('ntfs-formatter', {'path': str(formatter), 'sha256': digest})
            self.case.check('native-ntfs-tools-ready', True)
        elif self.filesystem == 'zfs':
            self.zfs.prepare()

    def create_vault(self, passphrase):
        parameters = self.case.recipe['parameters']
        self.terminal('create', 'create', ['--cipher', 'aes', '--filesystem', self.filesystem, str(self.source),
                                         cli_size(parameters['size_gb'])], passphrase)
        self.source_identity = image_identity(self.source, self.identity.uid)
        self.case.check('private-vault-created', self.source.stat().st_size == VERACRYPT_FILE_BYTES)
        self.case.check('create-left-no-attachment', self.detached('after-create'))
        Path(self.mountpoint).mkdir(mode=0o700)


class MacAttachedVeraCryptStorage(MacNativeVeraCryptStorage):
    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state)
        self.registry_before = self.mounts_before = None

    def mounts(self, label, *, cleanup=False):
        return self.native(label, ['/sbin/mount'], cleanup=cleanup).decode('utf-8')

    def prepare_image_prerequisites(self):
        self.registry_before = registry_sessions()
        self.mounts_before = sorted(self.mounts(self.filesystem + '-before').splitlines())
        super().prepare_image_prerequisites()

    def detached(self, label, *, cleanup=False):
        return (super().detached(label, cleanup=cleanup)
                and (self.mounts_before is None or (registry_sessions() == self.registry_before
                    and sorted(self.mounts(label + '-table', cleanup=cleanup).splitlines()) == self.mounts_before)))

    def attached_image(self, label, *, cleanup=False):
        if not self.source_unchanged():
            raise ValueError('VeraCrypt requires its original encrypted image')
        listing = self.listing(label + '-engine', cleanup=cleanup, allow_empty_mount=True)
        engine = veracrypt_case_session(listing, self.baseline, str(self.source), self.mountpoint)
        device = engine['device']
        current = self.inventory(label + '-disks', cleanup=cleanup)
        images = [row['image'] for row in current['images'] if any(item['device'] == device for item in row['devices'])]
        if len(images) != 1:
            raise ValueError('VeraCrypt requires one native attachment of the decrypted image')
        name = images[0]
        provider = Path(name).resolve(strict=True)
        if (provider.name != 'volume.dmg'
                or [item for item in current['images'] if item['image'] != name] != self.before['images']):
            raise ValueError('VeraCrypt lost its original decrypted virtual disk')
        provider_id = image_identity(provider, self.identity.uid)
        if provider.lstat().st_size != VERACRYPT_PROVIDER_BYTES:
            raise ValueError('VeraCrypt decrypted extent changed')
        table = self.mounts(label + '-mounts', cleanup=cleanup)
        auxiliary = mount_record(table, str(provider.parent))
        if auxiliary in self.mounts_before or not exact_transport(auxiliary, 'macfuse'):
            raise ValueError('VeraCrypt lacks its new macFUSE provider mount')
        return engine, name, provider, provider_id, current, table, auxiliary


class MacAPFSVeraCryptStorage(MacAttachedVeraCryptStorage):
    def observe(self, label, *, cleanup=False):
        engine, name, provider, provider_id, current, _, auxiliary = self.attached_image(label, cleanup=cleanup)
        topology = image_topology(current, self.before, name, allow_whole_store=True)
        carrier = topology['carrier'].removeprefix('/dev/')
        owned = {carrier, topology['container']}
        if (engine.get('mount') not in (None, '-', self.mountpoint)
                or engine['device'] not in {topology['carrier'], '/dev/' + topology['volume']}
                or registry_sessions() != self.registry_before
                or [row for row in current['disks']['disks'] if row['DeviceIdentifier'] not in owned] != self.before['disks']['disks']):
            raise ValueError('the APFS volume is outside the original native VeraCrypt session')
        packet = self.native(label + '-apfs', [DISKUTIL, 'apfs', 'list', '-plist', topology['container']], cleanup=cleanup)
        volume = apfs_volume(packet, topology, encrypted=False, locked=False)
        details = self.native(label + '-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
        result = mounted_volume(details, topology, volume, self.mountpoint)
        mount = self.probe.read_mount(self.mountpoint)
        if (mount['source'] != '/dev/' + result['volume'] or mount['filesystem'] != 'apfs'
                or mount['readonly'] is not False or not self.source_unchanged()
                or image_identity(provider, self.identity.uid) != provider_id):
            raise ValueError('the held APFS mount differs from the verified VeraCrypt volume')
        return result | {'descriptor': mount, 'provider': str(provider), 'provider_identity': provider_id, 'auxiliary': auxiliary}


class MacNTFSVeraCryptStorage(MacAttachedVeraCryptStorage):
    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state)
        self.owned = None

    def binding(self, label, *, cleanup=False):
        engine, name, provider, provider_id, current, table, auxiliary = self.attached_image(label, cleanup=cleanup)
        device = engine['device']
        if owned_whole_image_device(current, self.before, name, VERACRYPT_PROVIDER_BYTES) != device:
            raise ValueError('VeraCrypt NTFS lost its original decrypted virtual disk')
        row = mount_record(table, self.mountpoint)
        mount = self.probe.read_mount(self.mountpoint)
        self.verify_session(engine, provider, provider_id, row, auxiliary, mount)
        packet = self.native(label + '-info', [DISKUTIL, 'info', '-plist', device], cleanup=cleanup)
        volume = mounted_ntfs_volume(device, self.mountpoint, VERACRYPT_PROVIDER_BYTES, row=row, packet=packet,
                                     mount=mount, backing_device=self.source_identity[0], uid=self.identity.uid)
        return volume | {'provider': str(provider), 'provider_identity': provider_id, 'auxiliary': auxiliary}

    def verify_session(self, engine, provider, provider_id, row, auxiliary, mount):
        sessions = registry_sessions()
        path = session_path(self.source_identity)
        if sessions == self.registry_before and engine.get('mount') == self.mountpoint:
            return
        if (path.name in self.registry_before or sessions != sorted([*self.registry_before, path.name])
                or engine.get('mount') not in (None, '-', self.mountpoint)):
            raise ValueError('VeraCrypt NTFS mount has an unexpected original session')
        record = private_session(path)
        expected = {'apple': False, 'source': str(self.source), 'source_dev': self.source_identity[0],
                    'source_ino': self.source_identity[1], 'image': str(provider), 'image_dev': provider_id[0],
                    'image_ino': provider_id[1], 'auxiliary_mount': auxiliary, 'mountpoint': self.mountpoint,
                    'kind': 'Ntfs', 'readonly': False, 'pid': 0, 'native_device': engine['device'],
                    'mount_identity': row, 'mount_dev': mount['root']['device']}
        if any(record.get(key) != value for key, value in expected.items()):
            raise ValueError('VeraCrypt NTFS registry does not match the verified encrypted source and mount')

    def observe(self, label, *, cleanup=False):
        volume = self.binding(label, cleanup=cleanup)
        self.owned = volume
        mount = volume['descriptor']
        boot = native_ntfs_boot_sector(mount['source'], VERACRYPT_PROVIDER_BYTES)
        if (not self.source_unchanged() or self.probe.read_mount(self.mountpoint) != mount
                or image_identity(Path(volume['provider']), self.identity.uid) != volume['provider_identity']):
            raise ValueError('VeraCrypt NTFS source or mount changed during the boot sector check')
        return volume | {'boot': boot}

    def cleanup(self):
        if self.owned is not None and self.volume is None and not self.case.retained:
            try:
                if not self.detached('ntfs-reconcile', cleanup=True) and self.binding('ntfs-owned', cleanup=True) == self.owned:
                    self.native('closed-ntfs-volume', self.close_arguments(), cleanup=True)
            except (OSError, ValueError, TypeError, KeyError):
                pass  # The inherited release check reports unresolved native ownership.
        return super().cleanup()


class MacZFSVeraCryptStorage(MacAttachedVeraCryptStorage):
    def __init__(self, case, inputs, state):
        super().__init__(case, inputs, state)
        self.zfs = MacZFSVault(self)

    def observe(self, label, *, cleanup=False):
        engine, name, _, _, current, _, auxiliary = self.attached_image(label, cleanup=cleanup)
        if engine.get('mount') not in (None, '-', self.mountpoint):
            raise ValueError('VeraCrypt OpenZFS belongs to a different mount')
        return self.zfs.observe(label, current, name, VERACRYPT_PROVIDER_BYTES, auxiliary=auxiliary, cleanup=cleanup)

    def detached(self, label, *, cleanup=False):
        return super().detached(label, cleanup=cleanup) and self.zfs.detached(label + '-zfs', cleanup=cleanup)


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
    if filesystem == 'zfs':
        lifecycle = MacZFSVeraCryptStorage(case, inputs, state)
    elif filesystem == 'ntfs':
        lifecycle = MacNTFSVeraCryptStorage(case, inputs, state)
    elif filesystem == 'apfs':
        lifecycle = MacAPFSVeraCryptStorage(case, inputs, state)
    elif filesystem in NATIVE_DOS_MOUNTS:
        lifecycle = MacNativeVeraCryptStorage(case, inputs, state)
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
