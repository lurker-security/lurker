"""Use private binary keyfiles on an installed native storage lifecycle."""

import os
import secrets
import stat

from .age_passphrase import terminal_check
from .catalog import assertion
from .credential_smoke import keyfile_snapshot
from .installed_helper import installed_package_unchanged
from .linux_btrfs_recipe import linux_btrfs_lifecycle_recipe
from .linux_create_policy import no_private_sessions
from .mount_paths import mount_root_metadata, open_mount_directory
from .schema import case_key
from .storage_source_digest import storage_fixture_image_hash


KEYFILES = ('original.bin', 'clone.bin', 'changed.bin')
LUKS_AUTH_REFUSAL = 'No key available with this passphrase.'


def linux_keyfile_regression_recipe(host, backend):
    if backend == 'veracrypt':
        recipe = linux_btrfs_lifecycle_recipe(host, 'R08', backend='luks')
        recipe['key'] = recipe['key'].replace('/luks/', '/veracrypt/')
        recipe['parameters']['profile']['backend'] = 'veracrypt'
        recipe['parameters'].update(create_selection='explicit-native-cli',
                                    create_profile={'backend': 'veracrypt', 'cipher': 'aes'})
        return keyfile_lifecycle_recipe(recipe, 'No device header detected with this passphrase.')
    recipe = linux_btrfs_lifecycle_recipe(host, 'R08', backend=backend)
    return keyfile_lifecycle_recipe(recipe, LUKS_AUTH_REFUSAL)


def freebsd_keyfile_regression_recipe():
    from .storage_recipe import storage_smoke_recipe
    recipe = storage_smoke_recipe('freebsd', 'S03')
    recipe['key'] = recipe['key'].replace('/S03/geli/ufs2/container/', '/R08/geli/ufs2/inner/')
    recipe['id'] = 'R08'
    return keyfile_lifecycle_recipe(recipe, 'Wrong key for md')


def dragonfly_keyfile_regression_recipe():
    from .storage_recipe import storage_smoke_recipe
    recipe = storage_smoke_recipe('dragonflybsd', 'S03')
    recipe['key'] = recipe['key'].replace('/S03/luks1/ufs1/container/', '/R08/luks1/ufs1/inner/')
    recipe['id'] = 'R08'
    return keyfile_lifecycle_recipe(recipe, LUKS_AUTH_REFUSAL)


def keyfile_lifecycle_recipe(recipe, wrong_key_message):
    recipe['key'] = recipe['key'].replace('/passphrase/', '/keyfile/')
    case_key(recipe['key'])
    recipe['suite'] = 'regression'
    parameters = recipe['parameters']
    parameters['profile'].update(credential='keyfile', cli_prompt_policy='no-prompt')
    parameters.update(credential_generation='random-binary-32-bytes', credential_storage='private-files',
                      input_channel='private-binary-keyfile')
    parameters['private_diagnostics'] = {
        'changed-keyfile': {'no-key': wrong_key_message},
    }
    checks = []
    for check in recipe['assertions']:
        checks.append(check)
        if check['id'] == 'mountpoint-admitted':
            checks.append(assertion('binary-keyfiles-private'))
        elif check['id'] == 'close-write-native-resources-released':
            checks.extend(assertion(name) for name in ('changed-keyfile-original-installed', 'changed-keyfile-source-admitted',
                                                         'changed-keyfile-terminal-protocol', 'changed-keyfile-refused',
                                                         'changed-keyfile-no-session', 'changed-keyfile-ciphertext-stable'))
        elif check['id'] == 'source-identity-stable':
            checks.append(assertion('binary-keyfiles-unchanged'))
    recipe['assertions'] = checks
    return recipe


def prepare_binary_keyfiles(case, *, negative=True):
    parent = case.work / 'payload'
    parent.mkdir(mode=0o700, exist_ok=True)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
        raise ValueError('Binary keyfiles require the private case payload directory')
    directory = parent / 'keyfiles'
    directory.mkdir(mode=0o700)
    names = KEYFILES if negative else KEYFILES[:2]
    paths = {name: directory / name for name in names}
    original = b'\x00\x0a' + secrets.token_bytes(30)
    values = (original, original, b'\x01' + original[1:]) if negative else (original, original)
    for name, value in zip(names, values, strict=True):
        # Write the original inode directly so UFS does not defer its rename ctime.
        descriptor = os.open(paths[name], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(value)
    initial = {name: keyfile_snapshot(path) for name, path in paths.items()}
    valid = all(initial[name] is not None and initial[name][1] == value
                for name, value in zip(names, values, strict=True))
    case.check('binary-keyfiles-private', valid and len({record[0][:2] for record in initial.values()}) == len(names))
    return paths, initial


def keyfile_arguments(argv, case, action, keyfile):
    path, original = keyfile
    if action == 'changed-keyfile':
        name = 'changed.bin'
    elif action == 'create':
        name = 'original.bin'
    elif action in ('open-write', 'open-append', 'open-verify'):
        name = 'clone.bin'
    else:
        raise ValueError('Binary keyfile requires an admitted create or open')
    if path != case.work / 'payload' / 'keyfiles' / name or original is None or keyfile_snapshot(path) != original:
        raise ValueError('Binary keyfile differs from its original private input path')
    return [*argv[:-2], '--key-file', str(path), *argv[-2:]]


def observe_changed_keyfile(case, frontend, fixture, keyfile):
    claim, phase = fixture.claim, fixture.state
    from .storage_recipe import storage_case_recipe
    identity = fixture.identity
    expected = storage_case_recipe(identity.host_id, 'R08', backend=case.recipe['parameters']['profile']['backend'])
    devices = {'Linux': ('kernel_loops',), 'FreeBSD': ('kernel_mds', 'native_sessions'),
               'DragonFly': ('kernel_vnodes', 'kernel_mappers')}.get(identity.system)
    if (case.recipe != expected or devices is None
            or fixture.case is not case or case.retained or fixture.uncertain or phase['status'] != 'closed'
            or phase['next_phase'] != 1 or frontend.next_action != 3 or frontend.last_dispatched != 'close-write'):
        raise ValueError('Changed keyfile requires the original closed native storage fixture')
    installed = installed_package_unchanged(frontend.state)
    case.add_evidence('changed-keyfile-installed-source', installed)
    case.check('changed-keyfile-original-installed', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    directory = open_mount_directory(claim['source_parent'])
    try:
        original = None
        if mount_root_metadata(os.fstat(directory)) == claim['source_parent_identity']:
            original = storage_fixture_image_hash(directory, claim['source'])
        case.check('changed-keyfile-source-admitted', original is not None)
        command = frontend.command_argv('open-write', claim['image'], claim['mountpoint'])
        result = case.private_operation('changed-keyfile', keyfile_arguments(command, case, 'changed-keyfile', keyfile),
                                        case.work, fixture.environment, fixture.inputs, timeout_seconds=300)
        after, closed = None, False
        try:
            if result['status'] == 'completed' and not case.retained:
                observed = fixture.call('verify-closed')
                release = observed['state']['release']
                closed = (observed['state']['status'] == 'closed' and observed['state']['next_phase'] == 1
                          and all(release.get(name) == 0 for name in (*devices, 'process_references'))
                          and (identity.system != 'Linux' or no_private_sessions(fixture.environment['TMPDIR'])))
                after = storage_fixture_image_hash(directory, claim['source'])
        except (OSError, ValueError) as error:
            case.add_evidence('changed-keyfile-observation-error', {'error_type': type(error).__name__})
        if not closed or after != original:
            fixture.uncertain = True
        case.add_evidence('changed-keyfile-ciphertext', {'before': original, 'after': after, 'closed': closed})
        terminal_check(case, 'changed-keyfile-terminal-protocol', result)
        case.check('changed-keyfile-refused', type(result['exit']) is int and result['exit'] > 0
                   and result['diagnostics'].get('no-key') is True)
        case.check('changed-keyfile-no-session', closed)
        case.check('changed-keyfile-ciphertext-stable', after == original)
    finally:
        os.close(directory)
