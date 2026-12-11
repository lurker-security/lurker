"""Run V01 on the installed Apple image and encrypted APFS file routes."""

import os

from .catalog import assertion
from .installed_helper import installed_package_unchanged
from .macos_image_case import MacImageLifecycle, admit_image_case, mount_permissions
from .macos_image_recipe import macos_image_recipe
from .macos_payload import MacImageMountProbe
from .macos_program import administrator_python
from .macos_storage_workload import PHASES, macos_storage_assertions, verify_macos_storage_access, verify_macos_storage_workload
from .mount_paths import open_mount_directory
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'macos-image-storage'


def macos_image_storage_recipe(backend):
    original = macos_image_recipe(backend)
    prefix = original['assertions'][:8 if backend == 'apfs' else 7]
    prefix.insert(1, assertion('pinned-inputs-match'))
    parameters = {name: value for name, value in original['parameters'].items() if name != 'payload_sha256'}
    checks = prefix + macos_storage_assertions()
    checks.extend((assertion('installed-source-unchanged'), assertion('cleanup-complete')))
    return original | {'id': 'V01', 'key': original['key'].replace('/M01/', '/V01/'), 'operation': OPERATION,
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

    def exercise(self, passphrase):
        case = self.case
        self.mount_parent.mkdir(mode=0o700)
        original_uuid = self.create_image(passphrase)
        for phase in PHASES:
            backend = self.backend if phase == 'write' else 'auto'
            self.terminal(phase, 'mount', [str(self.source), self.mountpoint], passphrase, backend=backend)
            self.volume = self.observe(phase + '-mounted')
            original_uuid = original_uuid or self.volume['uuid']
            mount = {'mountpoint': self.mountpoint, 'volume': self.volume['volume'], 'uuid': self.volume['uuid']}
            case.add_evidence(phase + '-root-permissions', mount_permissions(self.mountpoint, mount['volume']))
            case.check(phase + '-original-native-mount', self.volume['uuid'] == original_uuid)
            verify_macos_storage_workload(self, phase, mount)
            if phase == 'write':
                verify_macos_storage_workload(self, 'namespace', mount)
            if phase == 'verify':
                probe = MacImageMountProbe(self.mountpoint, mount['volume'], mount['uuid'])
                descriptor = open_mount_directory(self.mountpoint)
                try:
                    bound = probe.identity(self.mountpoint, descriptor)
                    verify_macos_storage_access(self, bound, probe)
                finally:
                    os.close(descriptor)
            self.close(phase + '-close', phase + '-volume-before-close')
            case.check(phase + '-detached', self.detached(phase + '-after-close'))
            self.volume = None
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


def macos_image_storage_case(case, inputs, identity, state, archive, owner):
    admit_image_case(case, identity, macos_image_storage_recipe(case.recipe['parameters']['backend']))
    if (not isinstance(owner, dict) or owner.get('host_id') != identity.host_id or owner.get('uid') != identity.uid
            or owner.get('machine') != identity.machine or owner.get('boot') != identity.boot):
        raise ValueError('Mac storage requires the active case host lock')
    MacImageStorage(case, inputs, state, identity, owner, archive).run()
