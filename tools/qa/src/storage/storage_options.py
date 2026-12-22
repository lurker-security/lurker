"""Check storage refusals with the installed CLI and owned test fixtures."""

import os
import platform
import secrets

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.freebsd.freebsd_fixture_case import FreeBSDStorageFixture
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.macos.macos_option_fixture import MacOptionFixture
from lurker_lab.suites.macos.macos_storage_refusal import macos_storage_refusal
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, observe_tree
from .storage_cli_frontend import CliStorageFrontend
from .storage_fixture_case import LinuxStorageFixture, StorageFixtureFailure
from .storage_inventory import capture_storage
from .storage_options_recipe import macos_storage_refusal_recipe, storage_options_recipe
from .storage_smoke import storage_leaf_matches
from .storage_smoke_cleanup import cleanup_storage_smoke
from .storage_source_digest import storage_fixture_image_hash


def storage_option_refusal(case, inputs, identity, state, owner):
    case.guard()
    shared_mac = identity.host_id == 'macos'
    recipe = (macos_storage_refusal_recipe(case.planned['key']) if shared_mac and case.recipe['id'] != 'V08'
              else storage_options_recipe(identity.host_id))
    system = 'Darwin' if shared_mac else recipe['parameters']['profile']['system']
    if (case.recipe != recipe or case.planned['key'] != recipe['key'] or case.status != 'PASS' or case.retained
            or identity.system != system or platform.system() != identity.system
            or os.getuid() == 0 or os.getuid() != os.geteuid() or identity.uid != os.getuid()):
        raise ValueError('Storage refusal requires its assigned native login user and original recipe')

    if shared_mac and recipe['id'] != 'V08':
        return macos_storage_refusal(case, inputs, identity, state, owner)

    environment = private_environment(case, inputs)
    frontend = CliStorageFrontend(case, inputs, identity, state, environment, owner=owner)
    _, original_storage = capture_storage(case, inputs, identity, environment, 'storage-before')
    if original_storage.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    fixtures = {'Linux': LinuxStorageFixture, 'FreeBSD': FreeBSDStorageFixture, 'NetBSD': NetBSDStorageFixture,
                'OpenBSD': OpenBSDStorageFixture, 'DragonFly': DragonFlyStorageFixture, 'Darwin': MacOptionFixture}
    try:
        fixture = fixtures[identity.system](case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})
    ready = False
    try:
        exercise_options(case, frontend, fixture)
        installed = installed_package_unchanged(state)
        case.add_evidence('options-installed-source-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
        ready = True
    finally:
        cleanup = (fixture.cleanup(original_storage) if shared_mac else
                   cleanup_storage_smoke(case, inputs, identity, environment, None, fixture, original_storage))
        private = cleanup_private_trees(case) if cleanup['clean'] else {'clean': False}
        case.add_evidence('options-private-cleanup', private)
        if cleanup['clean'] and not private['clean']:
            case.cleanup = 'retained'
            case.retained.append({'kind': 'storage-options-private-files', 'operation': str(case.work), 'reason': 'protocol'})
    if ready:
        case.check('native-inventory-restored', cleanup['inventory_restored'] and not case.retained)
        case.check('cleanup-complete', cleanup['clean'] and private['clean'])


def new_option_directory(directory):
    directory.mkdir(mode=0o700)
    leaf = mount_root_metadata(directory.lstat())
    # BSD directories can inherit the group of the workspace.
    if leaf['gid'] != os.getgid() and leaf['gid'] == directory.parent.stat().st_gid:
        descriptor = open_mount_directory(str(directory))
        try:
            if (mount_root_metadata(os.fstat(descriptor)) == leaf
                    and leaf['uid'] == os.getuid() and leaf['mode'] == 0o40700):
                os.fchown(descriptor, -1, os.getgid())
                leaf = mount_root_metadata(os.fstat(descriptor))
        finally:
            os.close(descriptor)
    return leaf


def exercise_options(case, frontend, fixture):
    from .storage_commands import method_options
    claim = observe_options_fixture(case, fixture, 'prepare', 'options-file-fixture-ready')['claim']
    image, mountpoint = claim['image'], claim['mountpoint']
    case.check('options-file-fixture-ready', claim['source'] is None and all(
        storage_leaf_matches(claim[name], claim[name + '_identity'], os.getuid(), os.getgid())
        for name in ('source_parent', 'mountpoint')))
    frontend.command('create', image, mountpoint, secrets.token_urlsafe(32).encode('ascii'))
    original = observe_options_fixture(case, fixture, 'bind-source', 'options-original-file-closed')
    case.check('options-original-file-closed', original['state']['status'] == 'closed'
               and original['state']['next_phase'] == 0 and original['claim']['source'] is not None)

    profile = case.recipe['parameters']
    method = method_options(profile['profile']['backend'])
    commands = [('readonly', 'removed-option', [frontend.binary, 'mount', *method, '--readonly', image, mountpoint])]
    directory = leaf = None
    if profile['directory_backend']:
        directory = fixture.directory if isinstance(fixture, MacOptionFixture) else case.work / 'payload' / 'invalid-directory'
        directory.parent.mkdir(mode=0o700)
        leaf = new_option_directory(directory)
        case.check('options-directory-fixture-ready', storage_leaf_matches(str(directory), leaf, os.getuid(), os.getgid()))
        commands.append(('directory-filesystem', 'invalid-selection',
                         [frontend.binary, 'create', '--method', profile['directory_backend'],
                          '--filesystem', profile['profile']['filesystem'], str(directory)]))
    for label, diagnostic, argv in commands:
        check_option_refusal(case, fixture, original['claim'], directory, leaf, label, diagnostic, argv)


def option_image_digest(claim):
    source_directory = open_mount_directory(claim['source_parent'])
    try:
        if mount_root_metadata(os.fstat(source_directory)) != claim['source_parent_identity']:
            raise ValueError('V08 lost its original file fixture directory')
        return storage_fixture_image_hash(source_directory, claim['source'])
    finally:
        os.close(source_directory)


def check_option_refusal(case, fixture, claim, directory, leaf, label, diagnostic, argv):
    digest = option_image_digest(claim)
    runtime_paths = [fixture.environment[name] for name in ('HOME', 'TMPDIR')]
    runtime = [observe_tree(path) for path in runtime_paths]
    _, before = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, label + '-before')
    result = after_digest = None
    dispatched = False
    state_preserved = fixtures_preserved = False
    try:
        if before.get('valid') is True and all(tree['private'] and not tree['errors'] for tree in runtime):
            dispatched = True
            result = case.private_operation(label, argv, case.work, fixture.environment, fixture.inputs, timeout_seconds=90)
        if result is not None and result['status'] == 'completed' and not case.retained:
            _, after = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, label + '-after')
            state_preserved = after == before and runtime == [observe_tree(path) for path in runtime_paths]
            if state_preserved:
                observed = fixture.call('verify-closed')
                after_digest = option_image_digest(claim)
                fixtures_preserved = (observed['claim'] == claim and observed['state']['status'] == 'closed'
                                      and after_digest == digest
                                      and (directory is None or (
                                          storage_leaf_matches(str(directory), leaf, os.getuid(), os.getgid())
                                          and list(directory.parent.iterdir()) == [directory])))
    except (OSError, ValueError) as error:
        case.add_evidence(label + '-observation-error', {'error_type': type(error).__name__})
    finally:
        if dispatched and (not state_preserved or not fixtures_preserved):
            fixture.uncertain = True
        case.add_evidence(label + '-preservation', {'native_state_unchanged': state_preserved,
                                                   'owned_fixtures_unchanged': fixtures_preserved,
                                                   'before_sha256': digest, 'after_sha256': after_digest})
    if result is None:
        case.check(label + '-terminal-protocol', False)
    terminal_check(case, label + '-terminal-protocol', result)
    case.check(label + '-exit', result['exit'])
    case.check(label + '-diagnostic', result['diagnostics'].get(diagnostic) is True)
    case.check(label + '-native-state-preserved', state_preserved)
    case.check(label + '-owned-fixtures-preserved', fixtures_preserved)


def observe_options_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as failure:
        result = failure.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') in {'timeout', 'observer-timeout'} else 'assertion')
    except (OSError, ValueError) as error:
        if not isinstance(fixture, MacOptionFixture):
            raise
        fixture.uncertain = True
        case.add_evidence(assertion + '-observation-error', {'problem': str(error)})
        case.check(assertion, False)
