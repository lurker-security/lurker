"""Inspect the create profile left by an installed Linux directory engine."""

import os
from pathlib import Path
import platform

from lurker_lab.common.records import sha256_file
from .age_passphrase import terminal_check
from .catalog import assertion
from .directory_profile import directory_profile_recipe, read_directory_profile
from .linux_guard import root_path
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata


OPERATION = 'linux-directory-create-profile'
CRYFS_BINARY = Path('/usr/lib/lurker/libexec/lurker/backends/cryfs')
CRYFS_PROFILE_LINES = {'filesystem_version': '- Filesystem format version: 0.10',
                       'cipher': '- Cipher: aes-256-gcm', 'block_size': '- Blocksize: 16384 bytes'}


def linux_directory_profile_recipe(host, backend):
    recipe = directory_profile_recipe(linux_preferences_recipe(host, backend)) | {'operation': OPERATION}
    if backend == 'cryfs':
        recipe['parameters']['private_diagnostics'] = {
            'cryfs-profile': {name: {'line': line} for name, line in CRYFS_PROFILE_LINES.items()}}
        recipe['assertions'][6:6] = [assertion('cryfs-profile-source-ready'), assertion('cryfs-profile-terminal-protocol'),
                                     assertion('cryfs-profile-exit', 0)]
    return recipe


class LinuxCryfsProfile(LinuxPreferences):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        self.backend_file = state['installed']['files'].get(str(CRYFS_BINARY).lstrip('/'), {})

    def exercise_create_profile(self, secret):
        case = self.case
        self.create_vault(secret)
        try:
            underlay = mount_root_metadata(self.point.lstat())
            before = read_directory_profile(self.vault, self.cipher, self.backing['directory'], self.backend)
            ready = (not os.path.ismount(self.point) and not self.session_remains()
                     and underlay['mode'] == 0o40700 and underlay['uid'] == self.identity.uid
                     and self.backend_file.get('executable') is True
                     and sha256_file(root_path(CRYFS_BINARY)) == self.backend_file['sha256'])
        except (OSError, ValueError, KeyError) as error:
            case.add_evidence('cryfs-profile-source-error', {'problem': str(error)})
            ready = False
        case.check('cryfs-profile-source-ready', ready)

        state_dir = Path(self.environment['HOME']) / 'cryfs-profile'
        state_dir.mkdir(mode=0o700)
        env = root_path(Path('/usr/bin/env').resolve(strict=True), single=False)
        argv = [str(env), 'CRYFS_FRONTEND=noninteractive', 'CRYFS_NO_UPDATE_CHECK=1',
                f'CRYFS_LOCAL_STATE_DIR={state_dir}', str(CRYFS_BINARY), '--foreground', '--unmount-idle', '0.05',
                '-o', 'ro', str(self.vault), str(self.point)]
        result = case.private_terminal_operation('cryfs-profile', argv, case.work, self.environment, self.inputs,
                                                 ['Password: '], [secret], timeout_seconds=120)
        terminal_check(case, 'cryfs-profile-terminal-protocol', result)
        case.check('cryfs-profile-exit', result['exit'])

        try:
            after = read_directory_profile(self.vault, self.cipher, self.backing['directory'], self.backend)
        except (OSError, ValueError, KeyError) as error:
            after = {'problem': str(error)}
        confirmed = {name: line for name, line in CRYFS_PROFILE_LINES.items() if result['diagnostics'][name]}
        case.add_evidence('directory-create-profile', {'config_before': before, 'config_after': after,
                                                       'confirmed_native_fields': confirmed})
        case.check('native-create-profile-match', before == after and confirmed == CRYFS_PROFILE_LINES)
        case.check('created-vault-closed', not os.path.ismount(self.point) and not self.session_remains()
                   and mount_root_metadata(self.point.lstat()) == underlay
                   and self.backing_action('observe', 'profile-backing') == self.backing)


def linux_directory_profile_case(case, inputs, identity, state, owner):
    expected = linux_directory_profile_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory profile inspection requires its original Linux login and recipe')
    runner = LinuxCryfsProfile if expected['parameters']['backend'] == 'cryfs' else LinuxPreferences
    runner(case, inputs, identity, state, owner).run()
