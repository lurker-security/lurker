"""Verify the public CryFS profile through an authenticated open."""

import os
from pathlib import Path

from lurker_lab.common.records import sha256_file
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.file_crypto.cms_selection import select_provider
from .cryfs_envelope import EXPECTED_FIELDS, CryFSMetadataCrypto, authenticated_create_profile
from .cryfs_profile_close import BSD_PATHS, bsd_profile_command, profile_mount_options
from .directory_profile import directory_profile_recipe, read_directory_profile
from lurker_lab.common.mount_paths import mount_root_metadata


CRYFS_PROFILE_LINES = {'filesystem-version': '- Filesystem format version: 0.10',
                       'cipher': '- Cipher: aes-256-gcm', 'block-size': '- Blocksize: 16384 bytes'}


def cryfs_profile_recipe(preferences, *, cleanup_checks=3):
    recipe = directory_profile_recipe(preferences, cleanup_checks=cleanup_checks, authenticated_cryfs=True)
    recipe['parameters'] = recipe['parameters'] | {
        'private_diagnostics': {'cryfs-profile': {name: {'line': line} for name, line in CRYFS_PROFILE_LINES.items()}}}
    recipe['assertions'][6:6] = [assertion('cryfs-profile-source-ready'), assertion('cryfs-profile-terminal-protocol'),
                                 assertion('cryfs-profile-exit', 0)]
    return recipe


def offline_cryfs_profile_recipe(preferences):
    recipe = directory_profile_recipe(preferences, authenticated_cryfs=True)
    recipe['parameters'] = recipe['parameters'] | {'cryfs_metadata': dict(EXPECTED_FIELDS)}
    return recipe


def offline_cryfs_crypto(case, inputs):
    selected = select_provider(inputs)
    try:
        if selected is None:
            raise ValueError('Preflight did not verify the native crypto library')
        return CryFSMetadataCrypto(selected['library'])
    except (OSError, ValueError, AttributeError) as error:
        case.block('setup', {'capability': 'cryfs.metadata-crypto', 'problem': str(error)})


def inspect_offline_cryfs_create_profile(runner, secret, crypto):
    case = runner.case
    runner.create_vault(secret)
    underlay = mount_root_metadata(runner.point.lstat())
    location = (runner.vault, runner.cipher, runner.backing['directory'], runner.backend)
    try:
        profile = read_directory_profile(*location, authenticate=lambda packet: authenticated_create_profile(packet, secret, crypto))
        public_after = read_directory_profile(*location)
    except (OSError, ValueError, TypeError, KeyError) as error:
        profile, public_after = {'error_type': type(error).__name__}, {}
    case.add_evidence('directory-create-profile', profile)
    expected = case.recipe['parameters']['cryfs_metadata']
    case.check('native-create-profile-match', bool(public_after) and profile == (public_after | expected))
    case.check('created-vault-closed', not os.path.ismount(runner.point) and not runner.session_remains()
               and underlay['uid'] == runner.identity.uid and underlay['mode'] == 0o40700
               and mount_root_metadata(runner.point.lstat()) == underlay
               and runner.backing_action('observe', 'profile-backing') == runner.backing)


def native_cryfs_profile(runner, secret, backend, env, vault, target, *, platform_options=(), bsd_close=False):
    case = runner.case
    state_dir = Path(runner.environment['HOME']) / 'cryfs-profile'
    state_dir.mkdir(mode=0o700)
    idle = [] if bsd_close else ['--unmount-idle', '0.05']
    argv = [str(env), 'CRYFS_FRONTEND=noninteractive', 'CRYFS_NO_UPDATE_CHECK=1',
            f'CRYFS_LOCAL_STATE_DIR={state_dir}', str(backend), '--foreground', *idle,
            *profile_mount_options(runner.identity.system), *platform_options, str(vault), str(target)]
    if bsd_close:
        argv = bsd_profile_command(runner.inputs, runner.compiled, argv)
    # Allow the BSD observer 90 seconds for the mount and 20 each for unmount and exit.
    result = case.private_terminal_operation('cryfs-profile', argv, case.work, runner.environment, runner.inputs,
                                             ['Password: '], [secret], timeout_seconds=150 if bsd_close else 120)
    terminal_check(case, 'cryfs-profile-terminal-protocol', result)
    case.check('cryfs-profile-exit', result['exit'])
    return {name: line for name, line in CRYFS_PROFILE_LINES.items() if result['diagnostics'][name]}


def inspect_cryfs_create_profile(runner, secret, backend_path, installed, root_path):
    case = runner.case
    backend_file = installed['files'].get(str(backend_path).lstrip('/'), {})
    runner.create_vault(secret)
    try:
        underlay = mount_root_metadata(runner.point.lstat())
        before = read_directory_profile(runner.vault, runner.cipher, runner.backing['directory'], runner.backend)
        ready = (not os.path.ismount(runner.point) and not runner.session_remains()
                 and underlay['mode'] == 0o40700 and underlay['uid'] == runner.identity.uid
                 and backend_file.get('executable') is True
                 and sha256_file(root_path(backend_path)) == backend_file['sha256'])
    except (OSError, ValueError, KeyError) as error:
        case.add_evidence('cryfs-profile-source-error', {'problem': str(error)})
        ready = False
    case.check('cryfs-profile-source-ready', ready)

    env = root_path(Path('/usr/bin/env').resolve(strict=True), single=False)
    confirmed = native_cryfs_profile(runner, secret, backend_path, env, runner.vault, runner.point,
                                     bsd_close=runner.identity.system in BSD_PATHS)
    try:
        after = read_directory_profile(runner.vault, runner.cipher, runner.backing['directory'], runner.backend)
    except (OSError, ValueError, KeyError) as error:
        after = {'problem': str(error)}
    case.add_evidence('directory-create-profile', {'config_before': before, 'config_after': after,
                                                   'confirmed_native_fields': confirmed})
    case.check('native-create-profile-match', before == after and confirmed == CRYFS_PROFILE_LINES)
    case.check('created-vault-closed', not os.path.ismount(runner.point) and not runner.session_remains()
               and mount_root_metadata(runner.point.lstat()) == underlay
               and runner.backing_action('observe', 'profile-backing') == runner.backing)
