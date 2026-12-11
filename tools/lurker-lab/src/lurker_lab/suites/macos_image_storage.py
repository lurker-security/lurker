"""Run V01 on the installed Apple image and encrypted APFS file routes."""

import os

from .catalog import assertion
from .installed_helper import installed_package_unchanged
from .macos_image_case import DISKUTIL, MacImageLifecycle, admit_image_case, mount_permissions
from .macos_image_evidence import NATIVE_DOS_MOUNTS, mounted_dos_image
from .macos_image_recipe import macos_image_recipe
from .macos_payload import MacImageMountProbe
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .mount_paths import open_mount_directory
from .mount_probe import case_mount_probe
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-image-storage'


def macos_image_storage_recipe(backend, filesystem='apfs'):
    original = macos_image_recipe(backend)
    if filesystem != 'apfs' and (backend != 'apple' or filesystem not in NATIVE_DOS_MOUNTS):
        raise ValueError('Mac image storage requires an assigned native filesystem and backend')
    prefix = original['assertions'][:8 if backend == 'apfs' else 7]
    prefix.insert(1, assertion('pinned-inputs-match'))
    parameters = {name: value for name, value in original['parameters'].items() if name != 'payload_sha256'}
    parameters['filesystem'] = filesystem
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
        try:
            self.admin = administrator_python()
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-mac-administrator-python'})
        self.payload_inputs = prepare_storage_case_inputs(case, archive)

    def observe(self, label, *, locked=False, cleanup=False):
        filesystem = self.case.recipe['parameters']['filesystem']
        if filesystem == 'apfs':
            return super().observe(label, locked=locked, cleanup=cleanup)
        if locked:
            raise ValueError('the selected image filesystem has no APFS volume to inspect')
        if not self.source_unchanged():
            raise ValueError('test image changed its original file identity')
        current = self.inventory(label + '-topology', cleanup=cleanup)
        details = self.native(label + '-info', [DISKUTIL, 'info', '-plist', self.mountpoint], cleanup=cleanup)
        volume = mounted_dos_image(current, self.before, str(self.source), self.mountpoint, details, filesystem=filesystem)
        self.case.add_evidence(label + '-identity', volume)
        return volume

    def exercise(self, passphrase):
        case = self.case
        filesystem = case.recipe['parameters']['filesystem']
        self.mount_parent.mkdir(mode=0o700)
        locked_uuid = self.create_image(passphrase)
        compiled = probe = None
        if filesystem in NATIVE_DOS_MOUNTS:
            compiled, probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        original = None
        for phase in PHASES:
            backend = self.backend if phase == 'write' else 'auto'
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase, backend=backend)
            self.volume = self.observe(phase + '-mounted')
            volume_id = self.volume['volume']
            identity = (self.volume['uuid'], self.volume.get('permissions'))
            original = original or identity
            if compiled is None:
                mount = {'mountpoint': self.mountpoint, 'volume': volume_id, 'uuid': self.volume['uuid']}
            else:
                mount = probe.read_mount(self.mountpoint)
                if (mount['source'] != '/dev/' + volume_id or mount['filesystem'] != NATIVE_DOS_MOUNTS[filesystem]
                        or mount['readonly'] is not False):
                    raise ValueError('the payload descriptor does not hold the verified image volume')
            case.add_evidence(phase + '-root-permissions', mount_permissions(self.mountpoint, volume_id))
            case.check(phase + '-original-native-mount', identity == original and locked_uuid in {None, identity[0]})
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
