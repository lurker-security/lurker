"""Verify that native BSD file creation preserves an existing destination."""

import hashlib
import os
import stat
import platform

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .bsd_reader_admin import bounded_regular_file
from .bsd_veracrypt_evidence import native_session_listing
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.file_crypto.file_objects import object_snapshot, same_protected_object
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_destination_refusal import original_lease_released
from lurker_lab.suites.packages.pkg_guard import root_path
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_inventory import capture_storage


OPERATION = 'bsd-file-destination-refusal'
ROUTES = {'freebsd': {'geli': 'ufs2', 'veracrypt': 'ufs2'}, 'netbsd': {'cgd': 'ufs2'},
          'openbsd': {'softraid': 'ufs2', 'raid1c': 'ufs2', 'veracrypt': 'ufs2'},
          'dragonflybsd': {'luks1': 'ufs1', 'veracrypt': 'hammer2'}}
SYSTEMS = {'freebsd': 'FreeBSD', 'netbsd': 'NetBSD', 'openbsd': 'OpenBSD', 'dragonflybsd': 'DragonFly'}
SENTINEL = b'Lurker V07 protected container destination\n'


def bsd_destination_recipe(host, backend):
    if backend not in ROUTES.get(host, {}):
        raise ValueError('V07 requires an admitted BSD file destination')
    filesystem = ROUTES[host][backend]
    diagnostic = 'File exists. Use --force only for an intentional replacement.'
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-state-readable', 'fixture-ready',
                                              'refuse-terminal-protocol')]
    checks.append(assertion('refuse-exit', 1))
    checks.extend(assertion(name) for name in ('refuse-diagnostic', 'destination-unchanged', 'native-state-restored',
                                              'no-active-create-lease', 'installed-source-unchanged', 'cleanup-complete'))
    return {'schema': 1, 'key': f'{host}/V07/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default',
            'id': 'V07', 'host': host, 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 600, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files', 'privilege': 'mixed',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'force': False, 'private_diagnostics': {
                'refuse': {'existing-destination': diagnostic}}},
            'assertions': checks}


def protected_destination(record, parent, uid):
    # On BSD the new file can inherit the group of its private parent.
    return (parent.st_uid == uid and parent.st_mode == stat.S_IFDIR | 0o700
            and record.get('kind') == 'regular' and record.get('valid') is True
            and record.get('mode') == 0o100600 and record.get('links') == 1
            and record.get('uid') == uid and record.get('gid') in {os.getgid(), parent.st_gid}
            and record.get('bytes') == len(SENTINEL)
            and record.get('sha256') == hashlib.sha256(SENTINEL).hexdigest())


def bsd_destination_refusal(case, inputs, identity, state):
    case.guard()
    recipe = bsd_destination_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != SYSTEMS[identity.host_id] or identity.system != platform.system()
            or not 0 < os.getuid() == os.geteuid() == identity.uid or case.retained or case.status != 'PASS'
            or case.recipe != recipe or case.planned['key'] != recipe['key']):
        raise ValueError('BSD V07 requires its original native login and recipe')
    binary = installed_candidate(case, state)
    environment = private_environment(case, inputs)
    try:
        sudo = str(root_path(identity.sudo, single=True))
        if not os.access(sudo, os.X_OK):
            raise ValueError('The protected BSD sudo command is not executable by the test login')
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'protected-bsd-sudo', 'problem': str(error)})

    def observe(label, *, cleanup=False):
        _, inventory = capture_storage(case, inputs, identity, environment, label + '-storage', cleanup=cleanup)
        if inventory.get('valid') is not True or case.retained:
            raise ValueError('BSD native storage inventory is unavailable')
        operation = case.cleanup_operation if cleanup else case.operation
        argv = [binary, 'session', '--json', '--color=never']
        result = operation(label + '-sessions', argv, case.work, environment, timeout_seconds=60)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            raise ValueError('BSD native session inventory is unavailable')
        return inventory, native_session_listing(bounded_regular_file(result['log'], 1024**2))

    try:
        before = observe('before')
    except (OSError, ValueError, TypeError, KeyError) as error:
        case.block('setup', {'capability': 'native-bsd-storage-state', 'problem': str(error)})
    case.check('native-state-readable', True)
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    target = payload / 'existing-container'
    atomic_bytes(target, SENTINEL)
    original = object_snapshot(target)
    clean = {'clean': False}
    case.cleanup = 'unknown'
    try:
        case.add_evidence('destination-before', original)
        case.check('fixture-ready', protected_destination(original, payload.lstat(), identity.uid))
        parameters = recipe['parameters']
        peer = ['--member', str(payload / 'second-member')] if parameters['backend'] == 'raid1c' else []
        argv = [sudo, '-n', '--', binary, 'create', '--method', parameters['backend'],
                '--filesystem', parameters['filesystem'], *peer, str(target), '--size=512MiB']
        result = case.private_terminal_operation('refuse', argv, case.work, environment, inputs, [], [], timeout_seconds=60)
        terminal_check(case, 'refuse-terminal-protocol', result)
        case.check('refuse-exit', result['exit'])
        case.check('refuse-diagnostic', result['diagnostics'].get('existing-destination') is True)
        after = object_snapshot(target)
        case.add_evidence('destination-identity', {'before': original, 'after': after})
        case.check('destination-unchanged', same_protected_object(original, after) and os.listdir(payload) == [target.name])
        case.check('native-state-restored', observe('after') == before)
        case.check('no-active-create-lease', original_lease_released(target, original, same_snapshot=same_protected_object))
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    finally:
        if not case.retained:
            try:
                if (observe('cleanup', cleanup=True) == before and os.listdir(payload) == [target.name]
                        and original_lease_released(target, original, same_snapshot=same_protected_object)):
                    clean = cleanup_private_trees(case)
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence('destination-cleanup-error', {'error_type': type(error).__name__})
        case.cleanup = 'clean' if clean['clean'] else 'retained'
        if not clean['clean'] and not case.retained:
            case.retained.append({'kind': 'bsd-create-destination', 'operation': str(case.work), 'reason': 'protocol'})
        case.add_evidence('destination-cleanup', clean)
    case.check('cleanup-complete', clean['clean'])
