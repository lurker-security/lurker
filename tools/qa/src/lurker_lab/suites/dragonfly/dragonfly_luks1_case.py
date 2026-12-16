"""Read and authenticate an original LUKS1 file on DragonFly."""

import os
import secrets

from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from .dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_fixture_case import StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_keyfile_regression import prepare_binary_keyfiles
from lurker_lab.suites.storage.storage_smoke import storage_leaf_matches, storage_original_command_terminal
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


def observe_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') in {'timeout', 'observer-timeout'} else 'assertion')


def dragonfly_luks1_profile_case(case, inputs, identity, package, owner):
    environment = private_environment(case, inputs)
    frontend = CliStorageFrontend(case, inputs, identity, package, environment, owner=owner)
    command, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, argv=command['argv'], exit_value=command['exit'],
                   duration_ms=command['duration_ms'], log=command['published_log'], failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    try:
        fixture = DragonFlyStorageFixture(case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})
    keyfile = frontend.binary_keyfile
    try:
        claim = observe_fixture(case, fixture, 'prepare', 'source-parent-admitted')['claim']
        case.check('source-parent-admitted', claim['source'] is None
                   and storage_leaf_matches(claim['source_parent'], claim['source_parent_identity'], identity.uid, os.getgid())
                   and storage_leaf_matches(claim['mountpoint'], claim['mountpoint_identity'], identity.uid, os.getgid()))
        positional = claim['image'], claim['mountpoint']
        if keyfile:
            paths, initial = prepare_binary_keyfiles(case, negative=False)
            frontend.command('create', *positional, keyfile=(paths['original.bin'], initial['original.bin']))
        else:
            secret = secrets.token_urlsafe(32).encode('ascii')
            frontend.command('create', *positional, secret)
        bound = observe_fixture(case, fixture, 'bind-source', 'created-source-owned')['claim']
        source, profile = bound['source'], bound['profile']
        case.check('created-source-owned', source['uid'] == identity.uid and source['gid'] == os.getgid()
                   and source['mode'] == 0o100600 and source['links'] == 1 and source['bytes'] == 536870912)
        for name in sorted(case.recipe['parameters']['native_profile']):
            case.check('luks1-' + name.replace('_', '-'), profile[name])
        case.check('luks1-pbkdf2-iterations-recorded', profile['pbkdf2_iterations'] >= 1000)
        if keyfile:
            frontend.command('open-write', *positional, keyfile=(paths['clone.bin'], initial['clone.bin']))
        else:
            frontend.command('open-write', *positional, secret)
        opened = observe_fixture(case, fixture, 'observe-open-write', 'original-ufs1-authenticated')
        chain = opened['state']['current_chain']
        case.check('original-ufs1-authenticated', chain['source'] == source and chain['profile'] == profile
                   and chain['filesystem']['filesystem'] == 'ufs1')
        closed = frontend.command('close-write', *positional)
        released = observe_fixture(case, fixture, 'observe-close-write', 'original-resources-released')['state']
        case.check('original-resources-released', storage_original_command_terminal(closed) and released['status'] == 'closed'
                   and all(released['release'][name] == 0 for name in ('kernel_vnodes', 'kernel_mappers', 'process_references')))
        if keyfile:
            case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in paths.items()} == initial)
    finally:
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, frontend, fixture, before)
        if keyfile and cleanup['clean']:
            private = cleanup_private_trees(case)
            case.add_evidence('luks1-keyfile-cleanup', private)
            if not private['clean']:
                cleanup['clean'] = False
                case.cleanup = 'retained'
                case.retained.append({'kind': 'binary-keyfile-inputs', 'operation': str(case.work), 'reason': 'protocol'})
    case.check('native-inventory-restored', cleanup['inventory_restored'])
    case.check('cleanup-complete', cleanup['clean'])
