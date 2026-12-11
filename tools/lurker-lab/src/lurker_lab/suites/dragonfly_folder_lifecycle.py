"""Verify the installed DragonFly helper and its live folder processes."""

import os
from pathlib import Path
import platform
import stat

from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .catalog import assertion
from .directory_lifecycle import PHASES
from .directory_payload import directory_payload_actions
from .directory_payload_case import execute_directory_payload
from .dragonfly_folder_roles import NATIVE_PROGRAM, observe_dragonfly_folder_roles
from .dragonfly_preferences import DragonFlyPreferences, dragonfly_preferences_recipe
from .mount_paths import mount_root_metadata
from .payload_spec import storage_sources
from .pkg_inputs import administrator_file
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'dragonfly-folder-lifecycle'
HELPER = '/usr/local/bin/lurker-helper'
CRYFS = '/usr/local/libexec/lurker/backends/cryfs'
CRYFS_PROVENANCE = '/usr/local/share/lurker/provenance/cryfs.json'
CRYFS_RUNTIME = {'privilege': 'root', 'source_kind': 'directory', 'allocator': 'upstream'}


def dragonfly_folder_lifecycle_recipe(backend):
    base = dragonfly_preferences_recipe(backend)
    key = base['key'].replace('/R02/', '/Y06/').replace('/cli/', '/helper/').replace('/default', '/helper-lifecycle')
    checks = [assertion(name) for name in ('installed-artifact-match', 'installed-helper-admitted')]
    if backend == 'cryfs':
        checks.append(assertion('cryfs-upstream-allocator-provenance'))
    checks.extend(assertion(name) for name in ('pinned-inputs-match', 'native-inventory-readable', 'plain-hammer2-backing',
                                              'create-helper-ok', 'ciphertext-directory-owned'))
    for phase in PHASES:
        checks.extend(assertion(phase + '-' + name) for name in ('helper-ok', 'native-roles-match'))
        checks.extend(assertion(phase + '-payload-' + action) for action in directory_payload_actions(phase))
        checks.extend(assertion(phase + '-' + name) for name in ('volume-before-close', 'close-helper-ok', 'detached'))
    checks.extend(assertion(name) for name in ('plain-hammer2-retired', 'native-inventory-restored', 'cleanup-complete'))
    return base | {'id': 'Y06', 'key': key, 'suite': 'platform', 'operation': OPERATION,
                   'parameters': {'backend': backend, 'inputs': storage_sources()}, 'assertions': checks}


class DragonFlyHelperFolder(DragonFlyPreferences):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        files = state['installed']['files']
        self.native_sha256 = files[NATIVE_PROGRAM.lstrip('/')]['sha256']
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

    def helper_action(self, label, action, **fields):
        path, _ = administrator_file(HELPER, self.helper_sha256)
        if path != HELPER:
            raise ValueError('DragonFly folder helper differs from the admitted executable')
        request = {'action': action, 'privilege_mode': 'privileged', 'volume_type': self.backend, **fields}
        result = self.case.private_json_operation(label, [path, 'run'], self.case.work, self.environment,
                                                  self.inputs, request, timeout_seconds=150)
        response = result['response']
        self.case.check(label + '-helper-ok', result['status'] == 'completed' and result['exit'] == 0
                        and result['protocol_valid'] is True and not self.case.retained
                        and all(response[name] is True for name in ('response_valid', 'ok', 'error_absent', 'stderr_empty')),
                        log=result['published_log'], failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')

    def create_vault(self, secret):
        self.vault = Path(self.backing['directory']['path']) / 'vault'
        self.helper_action('create', 'create', target=str(self.vault), source_kind='directory',
                           cipher='aes', force=False, passphrase=secret)
        self.cipher = mount_root_metadata(self.vault.lstat())
        self.case.check('ciphertext-directory-owned', stat.S_ISDIR(self.cipher['mode'])
                        and self.cipher['uid'] == self.identity.uid and self.cipher['device'] == self.backing['directory']['device'])
        self.prepare_mountpoint()

    def exercise(self, secret):
        case = self.case
        password = secret.decode('ascii')
        self.create_vault(password)
        for phase in PHASES:
            self.helper_action(phase, 'mount', source=str(self.vault), mountpoint=str(self.point), passphrase=password)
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
            self.helper_action(phase + '-close', 'unmount', target=str(self.point))
            case.check(phase + '-detached', not os.path.ismount(self.point) and not self.session_remains())


def dragonfly_folder_lifecycle_case(case, inputs, identity, state, owner, archive):
    expected = dragonfly_folder_lifecycle_recipe(case.recipe['parameters']['backend'])
    if (platform.system() != 'DragonFly' or identity.system != 'DragonFly' or identity.host_id != 'dragonflybsd'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key'] or not isinstance(owner, dict)
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('DragonFly helper lifecycle requires the assigned login, host lock and case')
    lifecycle = DragonFlyHelperFolder(case, inputs, identity, state, owner)
    prepare_storage_case_inputs(case, archive)
    lifecycle.run()
