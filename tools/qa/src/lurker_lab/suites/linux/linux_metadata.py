"""Create an installed CLI fixture and inspect its closed native header."""

import os
from pathlib import Path
import platform
import secrets

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_create_policy import no_private_sessions
from .linux_guard import root_path
from .linux_metadata_recipe import linux_metadata_recipe
from .linux_tcrypt_profile import MissingHeaderObserver, verified_tcrypt_header
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_cli_frontend import linux_installed_lease_tools
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context, storage_prompt_sequence
from lurker_lab.suites.storage.storage_refusal_observation import closed_ciphertext_digest
from lurker_lab.suites.storage.storage_smoke import storage_leaf_matches
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY


def linux_metadata(case, inputs, identity, state, owner):
    case.guard()
    parameters = case.recipe['parameters']
    profile, credential = parameters['metadata_profile'], parameters['credential']
    expected = linux_metadata_recipe(identity.host_id, **profile, credential=credential, privilege=case.recipe['privilege'])
    if (platform.system() != 'Linux' or identity.system != 'Linux' or os.getuid() == 0
            or os.getuid() != os.geteuid() or os.getuid() != identity.uid or case.recipe != expected
            or case.planned['key'] != expected['key'] or case.status != 'PASS' or case.retained):
        raise ValueError('metadata case requires its original native Linux login-user recipe')

    tool = next((p for p in map(Path, ('/usr/sbin/cryptsetup', '/usr/bin/cryptsetup', '/sbin/cryptsetup'))
                 if p.is_file() and os.access(p, os.X_OK)), None)
    try:
        cryptsetup = str(root_path(tool.resolve(strict=True))) if tool is not None else None
    except (OSError, ValueError):
        cryptsetup = None
    if cryptsetup is None:
        case.block('setup', {'capability': 'cryptsetup', 'problem': 'native metadata authentication tool unavailable'})
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    _, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    try:
        fixture = LinuxStorageFixture(case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})

    ready = missing_observer = False
    try:
        exercise_metadata(case, inputs, fixture, binary, cryptsetup, state, profile, credential)
        ready = True
    except MissingHeaderObserver:
        missing_observer = True
    finally:
        # This fixture permits only closed-state operations. It can prove
        # retirement without a frontend and cannot force-detach a resource.
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, None, fixture, before)
        private = cleanup_private_trees(case) if cleanup['clean'] else {'clean': False}
        case.add_evidence('metadata-private-cleanup', private)
        if not private['clean'] and case.cleanup == 'clean':
            case.cleanup = 'retained'
            case.retained.append({'kind': 'metadata-private-files', 'operation': str(case.work), 'reason': 'protocol'})
    if missing_observer:
        if not cleanup['clean'] or not private['clean']:
            case.check('metadata-header-matches', False)
        case.block('setup', {'capability': 'compact-tcrypt-dump-libgcrypt-xts'})
    if ready:
        case.check('native-inventory-restored', cleanup['inventory_restored'] and not case.retained)
        case.check('cleanup-complete', cleanup['clean'] and private['clean'])


def exercise_metadata(case, inputs, fixture, binary, cryptsetup, state, profile, credential):
    veracrypt = profile['backend'] == 'veracrypt'
    login_user = case.recipe['privilege'] == 'login-user'
    claim = observe_metadata(case, fixture, 'prepare', 'metadata-source-admitted')['claim']
    image, mountpoint = claim['image'], claim['mountpoint']
    case.check('metadata-source-admitted', claim['source'] is None
               and storage_leaf_matches(claim['source_parent'], claim['source_parent_identity'], os.getuid(), os.getgid())
               and storage_leaf_matches(mountpoint, claim['mountpoint_identity'], os.getuid(), os.getgid()))
    create = storage_cli_command(fixture.identity.host_id, binary, 'create', image, mountpoint,
                                 create_profile=profile, login_user=login_user)
    authenticate = [cryptsetup, 'open', '--type', 'luks', '--test-passphrase', '--key-slot', '0', '--tries', '1']
    environment = fixture.environment
    if credential == 'keyfile':
        payload = case.work / 'payload'
        payload.mkdir(mode=0o700)
        keyfile = payload / 'credential.bin'
        atomic_bytes(keyfile, b'\x00\x0a' + secrets.token_bytes(30) if veracrypt else secrets.token_bytes(32))
        key = keyfile_snapshot(keyfile)
        case.check('metadata-keyfile-private', key is not None)
        result = case.private_operation('metadata-create', [*create[:-2], '--key-file', str(keyfile), *create[-2:]],
                                        case.work, environment, inputs, timeout_seconds=300)
    else:
        passphrase = secrets.token_urlsafe(32).encode('ascii')
        if login_user:
            prompts = ['Passphrase: ', 'Confirm passphrase: ']
            options = {}
        else:
            context = linux_prompt_context(fixture.identity.host_id, 'create', image, mountpoint, fixture.owner,
                                           lease_tools=None if veracrypt else linux_installed_lease_tools(state, binary),
                                           create_profile=profile)
            prompts = storage_prompt_sequence(context)
            options = {'storage_context': context}
        result = case.private_terminal_operation('metadata-create', create, case.work, environment, inputs,
                                                prompts, [passphrase] * len(prompts), timeout_seconds=300,
                                                **options)
    terminal_check(case, 'metadata-create-terminal-protocol', result)
    case.check('metadata-create-exit', result['exit'])
    admission_check = 'metadata-ciphertext-readable' if veracrypt else 'metadata-header-matches'
    original = observe_metadata(case, fixture, 'bind-source', admission_check)
    header = original['claim']['profile']
    if veracrypt:
        original_hash = closed_ciphertext_digest(fixture)
        case.add_evidence('metadata-closed-geometry', header)
        case.check(admission_check, original_hash is not None and header['format'] == 'tcrypt')
    else:
        version = 'luks1' if profile['backend'] == 'luks1' else 'luks2'
        case.add_evidence('metadata-native-header', header)
        case.check(admission_check, header['format'] == version and header['cipher'] == profile['cipher'] + '-xts-plain64'
                   and header['key_bits'] == 512 and header['keyslots'] == 1)

    if credential == 'keyfile' and keyfile_snapshot(keyfile) != key:
        case.check('metadata-authenticate-terminal-protocol', False)
    if veracrypt:
        key_options = ['--key-file', str(keyfile)] if credential == 'keyfile' else []
        authenticate = [cryptsetup, 'tcryptDump', '--veracrypt', '--batch-mode', *key_options, image]
        result = case.private_terminal_operation(
            'metadata-authenticate', authenticate, case.work, environment, inputs,
            ['Enter passphrase for ' + image + ': '], [b'' if credential == 'keyfile' else passphrase], timeout_seconds=120,
            credential_mode=PASSPHRASE_ENTRY, output_profile='tcrypt-header')
    elif credential == 'keyfile':
        result = case.private_operation('metadata-authenticate', [*authenticate, '--key-file', str(keyfile), image],
                                        case.work, environment, inputs, timeout_seconds=120)
    else:
        result = case.private_terminal_operation('metadata-authenticate', [*authenticate, image], case.work,
                                                environment, inputs, ['Enter passphrase for ' + image + ': '],
                                                [passphrase], timeout_seconds=120)
    terminal_check(case, 'metadata-authenticate-terminal-protocol', result)
    case.check('metadata-authenticate-exit', result['exit'])
    if veracrypt:
        if credential == 'keyfile' and keyfile_snapshot(keyfile) != key:
            case.check('metadata-header-matches', False)
        try:
            native_header = verified_tcrypt_header(
                case, result, profile['cipher'], image, original['claim']['source'],
                secret=passphrase if credential == 'passphrase' else None, key=key if credential == 'keyfile' else None)
        except MissingHeaderObserver:
            if original_hash != closed_ciphertext_digest(fixture):
                fixture.uncertain = True
                case.check('metadata-header-matches', False)
            raise
        case.add_evidence('metadata-native-header', native_header)
        case.check('metadata-header-matches', native_header == expected_tcrypt_header(profile['cipher']))
    after = observe_metadata(case, fixture, 'verify-closed', 'metadata-closed-source-preserved')
    release = after['state']['release']
    ciphertext_unchanged = True
    if veracrypt:
        after_hash = closed_ciphertext_digest(fixture)
        ciphertext_unchanged = original_hash == after_hash
        if not ciphertext_unchanged:
            fixture.uncertain = True
        case.add_evidence('metadata-ciphertext', {'before': original_hash, 'after': after_hash})
    userspace_released = True
    if login_user:
        userspace_released = no_private_sessions(environment['TMPDIR'])
        if not userspace_released:
            fixture.uncertain = True
        case.add_evidence('metadata-userspace-released', {'clean': userspace_released})
    case.check('metadata-closed-source-preserved', after['claim'] == original['claim']
               and after['state']['status'] == 'closed' and after['state']['next_phase'] == 0
               and release['kernel_loops'] == release['process_references'] == 0
               and ciphertext_unchanged and userspace_released
               and (credential != 'keyfile' or keyfile_snapshot(keyfile) == key))
    installed = installed_package_unchanged(state)
    case.add_evidence('metadata-installed-source-final', installed)
    case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)


def observe_metadata(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as failure:
        result = failure.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') == 'timeout' else 'assertion')
