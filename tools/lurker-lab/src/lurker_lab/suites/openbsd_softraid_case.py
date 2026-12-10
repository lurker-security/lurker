"""Inspect the original native OpenBSD CRYPTO file across one explicit open."""

import os
from pathlib import Path
import secrets

from .file_objects import identity as file_identity
from .installed import private_environment
from .linux_loop_identity import storage_source_record
from .mount_paths import mount_root_metadata, open_mount_directory
from .openbsd_crypto_chain import openbsd_chain_matches
from .openbsd_fixture_case import OpenBSDStorageFixture
from .openbsd_softraid_profile import decode_softraid_profile
from .storage_cli_frontend import CliStorageFrontend
from .storage_fixture_case import StorageFixtureFailure
from .storage_inventory import capture_storage
from .storage_smoke import storage_leaf_matches, storage_original_command_terminal
from .storage_smoke_cleanup import cleanup_storage_smoke


def observe_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') in {'timeout', 'observer-timeout'} else 'assertion')


def read_original_profile(claim):
    """The regular-file fixture has its RAID partition at byte zero."""
    parent = open_mount_directory(claim['source_parent'])
    try:
        if mount_root_metadata(os.fstat(parent)) != claim['source_parent_identity']:
            raise ValueError('Softraid profile source directory changed')
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open('image', flags, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            if storage_source_record(before) != claim['source']:
                raise ValueError('Softraid profile source differs from the original file')
            original = file_identity(before)
            packet = os.pread(descriptor, 4096, 8192)
            if (os.pread(descriptor, 4096, 8192) != packet
                    or file_identity(os.fstat(descriptor)) != original
                    or file_identity(os.stat('image', dir_fd=parent, follow_symlinks=False)) != original
                    or mount_root_metadata(Path(claim['source_parent']).lstat()) != claim['source_parent_identity']):
                raise ValueError('Softraid metadata changed during its read')
            return decode_softraid_profile(packet, 'softraid')
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def openbsd_softraid_metadata_case(case, inputs, identity, package, owner):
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
        fixture = OpenBSDStorageFixture(case, inputs, identity, environment, owner)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'protected-os-python', 'problem': 'native-storage-authority-unavailable'})
    try:
        claim = observe_fixture(case, fixture, 'prepare', 'source-parent-admitted')['claim']
        case.check('source-parent-admitted', claim['source'] is None
                   and storage_leaf_matches(claim['source_parent'], claim['source_parent_identity'], identity.uid, os.getgid())
                   and storage_leaf_matches(claim['mountpoint'], claim['mountpoint_identity'], identity.uid, os.getgid()))
        paths = claim['image'], claim['mountpoint']
        secret = secrets.token_urlsafe(32).encode('ascii')
        frontend.command('create', *paths, secret)
        bound = observe_fixture(case, fixture, 'bind-source', 'created-source-owned')['claim']
        source = bound['source']
        case.check('created-source-owned', source['uid'] == identity.uid and source['gid'] == os.getgid()
                   and source['mode'] == 0o100600 and source['links'] == 1 and source['bytes'] == 536870912)
        try:
            initial = read_original_profile(bound)
        except (OSError, ValueError) as error:
            initial = {'problem': str(error)}
        case.add_evidence('softraid-create-profile', initial)
        expected = case.recipe['parameters']['native_profile']
        case.check('native-profile-match', all(initial.get(field) == value for field, value in expected.items()))
        frontend.command('open-write', *paths, secret)
        opened = observe_fixture(case, fixture, 'observe-open-write', 'original-ffs2-authenticated')
        case.check('original-ffs2-authenticated', openbsd_chain_matches(opened['state']['current_chain'], bound, identity.boot))
        closed = frontend.command('close-write', *paths)
        observed = observe_fixture(case, fixture, 'observe-close-write', 'original-resources-released')
        release = observed['state']['release']
        case.check('original-resources-released', storage_original_command_terminal(closed) and observed['state']['status'] == 'closed'
                   and all(release[name] == 0 for name in ('kernel_vnodes', 'kernel_softraid', 'process_references')))
        try:
            final = read_original_profile(observed['claim'])
        except (OSError, ValueError) as error:
            final = {'problem': str(error)}
        case.add_evidence('softraid-final-profile', final)
        case.check('native-profile-stable', initial == final)
    finally:
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, frontend, fixture, before)
    case.check('native-inventory-restored', cleanup['inventory_restored'])
    case.check('cleanup-complete', cleanup['clean'])
