"""Run V01 on the installed Apple image and encrypted APFS file routes."""

import os

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .macos_guardian_evidence import mount_record, registry_sessions
from .macos_image_case import DISKUTIL, MacImageLifecycle, admit_image_case, mount_permissions
from .macos_image_evidence import NATIVE_DOS_MOUNTS, mounted_dos_image, owned_whole_image_device
from .macos_image_recipe import macos_image_recipe
from .macos_payload import MacImageMountProbe
from .macos_plain_ntfs import macos_ntfs_formatter, mounted_ntfs_volume, native_ntfs_boot_sector
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .macos_zfs_vault import MacZFSVault
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-image-storage'
APPLE_MOUNT_PROBE_TYPES = NATIVE_DOS_MOUNTS | {'ntfs': 'ntfs', 'zfs': 'zfs'}
APPLE_FOREIGN_IMAGE_BYTES = 512 * 1024**2


def macos_image_storage_recipe(backend, filesystem='apfs'):
    original = macos_image_recipe(backend)
    if filesystem != 'apfs' and (backend != 'apple' or filesystem not in APPLE_MOUNT_PROBE_TYPES):
        raise ValueError('Mac image storage requires an assigned native filesystem and backend')
    prefix = original['assertions'][:8 if backend == 'apfs' else 7]
    prefix.insert(1, assertion('pinned-inputs-match'))
    parameters = {name: value for name, value in original['parameters'].items() if name != 'payload_sha256'}
    parameters['filesystem'] = filesystem
    if filesystem in ('ntfs', 'zfs'):
        parameters['size_gb'] = '0.5'
        prefix.insert(3, assertion('native-ntfs-tools-ready' if filesystem == 'ntfs' else 'native-openzfs-tools-ready'))
    checks = prefix + macos_storage_assertions(filesystem=filesystem)
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    key = f'macos/V01/{backend}/{filesystem}/inner/file/login-user/cli/passphrase/aes/default'
    return original | {'id': 'V01', 'key': key, 'operation': OPERATION,
                       'timeout_seconds': 1200, 'assertions': checks, 'parameters': parameters | {'inputs': storage_sources()}}


class MacImageStorage(MacImageLifecycle):
    def __init__(self, case, inputs, state, identity, owner, archive):
        super().__init__(case, inputs, state, case.recipe['parameters']['backend'])
        self.mount_parent = self.source.parent / 'plain'
        self.mountpoint = str(self.mount_parent / 'mount')
        self.identity, self.owner, self.package = identity, owner, state
        self.sudo = identity.sudo
        self.ntfs_baseline = None
        self.zfs = MacZFSVault(self) if case.recipe['parameters']['filesystem'] == 'zfs' else None
        try:
            self.admin = administrator_python()
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-mac-administrator-python'})
        self.payload_inputs = prepare_storage_case_inputs(case, archive)

    def detached(self, label, *, cleanup=False):
        return (super().detached(label, cleanup=cleanup)
                and (self.ntfs_baseline is None or self.observe_ntfs_baseline(label + '-ntfs', cleanup=cleanup) == self.ntfs_baseline)
                and (self.zfs is None or self.zfs.detached(label + '-zfs', cleanup=cleanup)))

    def observe_ntfs_baseline(self, label, *, cleanup=False):
        table = self.native(label, ['/sbin/mount'], cleanup=cleanup).decode('utf-8')
        return sorted(table.splitlines()), registry_sessions()

    def observe(self, label, *, locked=False, cleanup=False):
        filesystem = self.case.recipe['parameters']['filesystem']
        if filesystem == 'apfs':
            return super().observe(label, locked=locked, cleanup=cleanup)
        if locked:
            raise ValueError('the selected image filesystem has no APFS volume to inspect')
        if not self.source_unchanged():
            raise ValueError('test image changed its original file identity')
        current = self.inventory(label + '-topology', cleanup=cleanup)
        if filesystem == 'ntfs':
            device = owned_whole_image_device(current, self.before, str(self.source), APPLE_FOREIGN_IMAGE_BYTES)
            table = self.native(label + '-mounts', ['/sbin/mount'], cleanup=cleanup).decode('utf-8')
            details = self.native(label + '-info', [DISKUTIL, 'info', '-plist', device], cleanup=cleanup)
            mount = self.probe.read_mount(self.mountpoint)
            volume = mounted_ntfs_volume(device, self.mountpoint, APPLE_FOREIGN_IMAGE_BYTES, row=mount_record(table, self.mountpoint),
                                         packet=details, mount=mount, backing_device=self.source_identity[0], uid=self.identity.uid)
            volume['volume'] = device.removeprefix('/dev/')
            volume['boot'] = native_ntfs_boot_sector(device, APPLE_FOREIGN_IMAGE_BYTES)
            if not self.source_unchanged() or self.probe.read_mount(self.mountpoint) != mount:
                raise ValueError('Apple NTFS source or mount changed during observation')
        elif filesystem == 'zfs':
            volume = self.zfs.observe(label, current, str(self.source), APPLE_FOREIGN_IMAGE_BYTES, cleanup=cleanup)
        else:
            details = self.native(label + '-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
            volume = mounted_dos_image(current, self.before, str(self.source), self.mountpoint, details, filesystem=filesystem)
        self.case.add_evidence(label + '-identity', volume)
        return volume

    def prepare_image_prerequisites(self):
        case = self.case
        filesystem = case.recipe['parameters']['filesystem']
        if filesystem == 'ntfs':
            formatter, digest = macos_ntfs_formatter(self, 'ntfs-fskit')
            case.add_evidence('ntfs-formatter', {'path': str(formatter), 'sha256': digest})
            case.check('native-ntfs-tools-ready', True)
            self.ntfs_baseline = self.observe_ntfs_baseline('ntfs-baseline')
        elif filesystem == 'zfs':
            self.zfs.prepare()

    def exercise(self, passphrase):
        case = self.case
        filesystem = case.recipe['parameters']['filesystem']
        self.mount_parent.mkdir(mode=0o700)
        locked_uuid = self.create_image(passphrase)
        compiled = probe = None
        if filesystem in APPLE_MOUNT_PROBE_TYPES:
            compiled, probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
            self.probe = probe
        original = None
        for phase in PHASES:
            backend = self.backend if phase == 'write' else 'auto'
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase, backend=backend)
            self.volume = self.observe(phase + '-mounted')
            if filesystem == 'zfs':
                identity = self.volume['filesystem']
                mount = self.volume['descriptor']
                permissions = mount['root']
            else:
                volume_id = self.volume['volume']
                identity = (self.volume['uuid'], self.volume.get('permissions'), self.volume.get('boot'))
                if compiled is None:
                    mount = {'mountpoint': self.mountpoint, 'volume': volume_id, 'uuid': self.volume['uuid']}
                else:
                    mount = self.volume['descriptor'] if filesystem == 'ntfs' else probe.read_mount(self.mountpoint)
                    if (mount['source'] != '/dev/' + volume_id or mount['filesystem'] != APPLE_MOUNT_PROBE_TYPES[filesystem]
                            or mount['readonly'] is not False):
                        raise ValueError('the payload descriptor does not hold the verified image volume')
                permissions = mount['root'] if filesystem == 'ntfs' else mount_permissions(self.mountpoint, volume_id)
            original = original or identity
            case.add_evidence(phase + '-root-permissions', permissions)
            case.check(phase + '-original-native-mount', identity == original and locked_uuid in {None, self.volume.get('uuid')})
            verify_macos_storage_workload(self, phase, mount, compiled=compiled)
            if phase == 'write':
                verify_macos_storage_workload(self, 'namespace', mount, compiled=compiled)
            if phase == 'verify':
                if compiled is None:
                    probe = MacImageMountProbe(self.mountpoint, mount['volume'], mount['uuid'])
                    descriptor = open_mount_directory(self.mountpoint)
                    try:
                        mount = probe.identity(self.mountpoint, descriptor)
                    finally:
                        os.close(descriptor)
                verify_macos_storage_access(self, mount, probe)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-detached', self.detached(phase + '-after-close'))
            self.volume = None
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


def macos_image_storage_case(case, inputs, identity, state, archive, owner):
    parameters = case.recipe['parameters']
    admit_image_case(case, identity, macos_image_storage_recipe(parameters['backend'], parameters['filesystem']))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac storage requires the active case host lock')
    MacImageStorage(case, inputs, state, identity, owner, archive).run()
