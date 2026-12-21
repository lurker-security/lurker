"""Installed per-backend output refusal and atomic forced-publication cases."""

import hashlib
import os
from pathlib import Path
import secrets
import stat

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .cms_selection import select_provider, verified_selection
from .file_catalog import require_file_recipe
from .file_objects import descriptor_snapshot, object_snapshot, publication_observation, same_protected_object
from .file_output_recipe import REFUSALS
from .gpg_isolation import GnuPGIsolation
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, observe_tree


# A refusal must work without a passphrase. Give the CLI no controlling
# terminal. An early prompt then fails without leaving a waiting child.
NO_TERMINAL = """import subprocess,sys
status = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, start_new_session=True).returncode
if status < 0:
    print('Refusal command stopped by signal', file=sys.stderr)
raise SystemExit(status)
"""


def staging_observation(case):
    count, entries, valid = 0, 0, True
    for name in ('payload', 'home', 'tmp'):
        descriptor = None
        try:
            descriptor = os.open(case.work / name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
            info = os.fstat(descriptor)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('private staging root ownership differs')

            def error(_):
                nonlocal valid
                valid = False

            for relative, directories, files, current in os.fwalk('.', dir_fd=descriptor, follow_symlinks=False, onerror=error):
                entries += len(directories) + len(files)
                if relative.count(os.sep) > 32 or entries > 10000:
                    valid = False
                    break
                count += sum(item.startswith('.lurker-file-') for item in directories + files)
        except (OSError, ValueError):
            valid = False
        finally:
            if descriptor is not None:
                os.close(descriptor)
    return {'schema': 1, 'valid': valid, 'count': count}


def refusal_fixture(payload, label, kind, data):
    cell = payload / label
    cell.mkdir(mode=0o700)
    source, destination, other = [cell / name for name in ('input', 'output', 'other')]
    atomic_bytes(source, data)
    paths = {'source': source}
    if kind == 'same':
        destination = source
    elif kind == 'hardlink':
        os.link(source, destination)
    elif kind == 'symlink-input':
        destination.symlink_to(source.name)
    elif kind == 'symlink-other':
        atomic_bytes(other, b'Preserve this separate private fixture.\n')
        paths['link-target'] = other
        destination.symlink_to(other.name)
    elif kind == 'dangling':
        destination.symlink_to('missing-target')
        paths['link-target'] = cell / 'missing-target'
    elif kind == 'directory':
        destination.mkdir(mode=0o700)
        atomic_bytes(destination / 'child', b'Preserve this directory child.\n')
        paths['directory-child'] = destination / 'child'
    elif kind == 'fifo':
        os.mkfifo(destination, 0o600)
    elif kind == 'existing':
        atomic_bytes(destination, b'Preserve this existing output.\n')
    else:
        raise ValueError('unrecognized output refusal fixture')
    paths['destination'] = destination
    return source, destination, paths


def refusal_credentials(case, inputs, binary, environment, payload, backend, credential):
    """Give each refusal a valid file option. Test interactive prompt order separately."""
    key = payload / 'refusal.key'
    if backend != 'age':
        atomic_bytes(key, credential if backend == 'gnupg' else secrets.token_bytes(32))
        option = '--passphrase-file' if backend == 'gnupg' else '--key-file'
        return {action: [option, str(key)] for action in ('encrypt', 'decrypt')}
    public = payload / 'refusal.pub'
    for label, output, args in (
        ('refusal-key-pair', key, ['generateKeyPair', '--method', 'age']),
        ('refusal-recipient', public, ['recipientExport', '--method', 'age', '--private-key', str(key)]),
    ):
        result = case.private_operation(label, [binary, *args, '--output', str(output)], case.work, environment, inputs)
        info = object_snapshot(output)
        case.check(label, result['protocol_valid'] and result['status'] == 'completed' and result['exit'] == 0
                   and info.get('kind') == 'regular' and info['uid'] == os.getuid()
                   and info['mode'] == 0o100600 and info['links'] == 1 and info['bytes'] > 0,
                   argv=result['argv'], exit_value=result['exit'], log=result['published_log'],
                   duration_ms=result['duration_ms'])
    return {'encrypt': ['--recipient', str(public)], 'decrypt': ['--private-key', str(key)]}


def file_output(case, inputs, identity, state, fixture):
    parameters = case.recipe['parameters']
    backend = parameters['backend']
    require_file_recipe(case.recipe, identity, 'E09', backend=backend)
    if parameters['refusals'] != list(REFUSALS):
        raise ValueError('output refusal selection differs from the required cases')
    selected = select_provider(inputs) if backend == 'openssl' else None
    if os.geteuid() == 0 or not inputs.tools.get('python') or (backend == 'gnupg' and not inputs.tools.get('gpg')):
        case.block('setup', {'capability': 'login-user-' + backend, 'available': False})
    if backend == 'openssl' and selected is None:
        case.block('setup', {'capability': 'file.cms-shared', 'available': False})
    binary = installed_candidate(case, state)
    expected, fixture = parameters['input'], Path(fixture)
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    if observed.get('exists') is not True:
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    environment = private_environment(case, inputs)
    selection = verified_selection(case, inputs, environment, selected) if selected is not None else None
    isolation = GnuPGIsolation(case, inputs, environment) if backend == 'gnupg' else None
    if selection is not None:
        environment = selection.environment
    if isolation is not None:
        environment = isolation.environment

    def protected(before, after):
        return same_protected_object(before, after, identity.host_id)

    def native_observation():
        return isolation.observation() if isolation is not None else selection.observation() if selection is not None else {'kind': 'embedded-age'}

    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    source, cipher, restored = [payload / name for name in ('input.pdf', 'encrypted', 'restored.pdf')]
    case.cleanup = 'unknown'
    native = None
    try:
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before private staging')
        atomic_bytes(source, data)
        original_source = object_snapshot(source)
        credential = secrets.token_urlsafe(32).encode('ascii')
        for action, incoming, destination in (('encrypt', source, cipher), ('decrypt', cipher, restored)):
            label = action + '-force'
            previous = b'Existing output publication fixture.\n' + secrets.token_bytes(32)
            atomic_bytes(destination, previous)
            descriptor = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                original, input_before = object_snapshot(destination), object_snapshot(incoming)
                ready = (original == descriptor_snapshot(descriptor) and input_before.get('valid') is True
                         and original.get('links') == 1 and original.get('uid') == os.getuid()
                         and (original['device'], original['inode']) != (input_before['device'], input_before['inode']))
                case.check(label + '-fixture-ready', ready)
                prompts = ['New passphrase: ', 'Confirm new passphrase: '] if action == 'encrypt' else ['Passphrase: ']
                result = case.private_terminal_operation(label,
                    [binary, action, '--method', backend, '--passphrase', '--force', str(incoming), str(destination)],
                    case.work, environment, inputs, prompts, [credential] * len(prompts))
                terminal_check(case, label + '-terminal-protocol', result)
                case.check(label + '-exit', result['exit'])
                publication = publication_observation(destination, original, descriptor, previous)
                case.add_evidence(label + '-publication', publication)
                case.check(label + '-distinct-private-inode', publication['distinct_private_inode'])
                case.check(label + '-original-inode-preserved', publication['original_inode_preserved'])
                current = publication['current']
                matching = (current.get('bytes', 0) > 0 and current.get('sha256') != expected['sha256']) if action == 'encrypt' else (
                    current.get('bytes') == len(data) and current.get('sha256') == expected['sha256'] and destination.read_bytes() == data)
                case.check(label + '-bytes-match', matching and current.get('sha256') != hashlib.sha256(previous).hexdigest())
                current_input = object_snapshot(incoming)
                if current_input != input_before:
                    case.add_evidence(label + '-source-changes',
                                      {'changed': sorted(k for k in input_before if input_before[k] != current_input.get(k))})
                case.check(label + '-source-unchanged', protected(input_before, current_input))
                staging = staging_observation(case)
                case.add_evidence(label + '-staging', staging)
                case.check(label + '-staging-absent', staging['valid'] and staging['count'] == 0)
            finally:
                os.close(descriptor)
        options = refusal_credentials(case, inputs, binary, environment, payload, backend, credential)
        command = [inputs.tools['python'], '-I', '-S', '-B', '-c', NO_TERMINAL, binary]
        for action, incoming in (('encrypt', source), ('decrypt', cipher)):
            for kind in parameters['refusals']:
                label = action + '-refuse-' + kind
                private_input, refused, paths = refusal_fixture(payload, label, kind, incoming.read_bytes())
                before = {name: object_snapshot(path) for name, path in paths.items()}
                case.check(label + '-fixtures-ready', all(item.get('valid') is True for item in before.values()))
                native_before = native_observation()
                flags = [] if kind == 'existing' else ['--force']
                result = case.private_operation(label,
                    [*command, action, '--method', backend, *options[action], *flags, str(private_input), str(refused)],
                    case.work, environment, inputs, timeout_seconds=parameters['refusal_timeout_seconds'])
                terminal_check(case, label + '-terminal-protocol', result)
                case.check(label + '-exit', result['exit'])
                diagnostics = result['diagnostics']
                case.check(label + '-no-prompt', diagnostics.get('prompt') is False)
                case.check(label + '-diagnostic', diagnostics.get('refusal') is True and diagnostics.get('signal') is False)
                after = {name: object_snapshot(path) for name, path in paths.items()}
                case.add_evidence(label + '-objects', {'before': before, 'after': after})
                case.check(label + '-objects-unchanged', all(protected(before[n], after[n]) for n in paths))
                native_after = native_observation()
                case.add_evidence(label + '-backend', {'before': native_before, 'after': native_after})
                case.check(label + '-backend-unused', native_after == native_before)
                staging = staging_observation(case)
                case.add_evidence(label + '-staging', staging)
                case.check(label + '-staging-absent', staging['valid'] and staging['count'] == 0)
        order = {}
        for action, incoming in (('encrypt', source), ('decrypt', cipher)):
            label = action + '-prompt-order'
            private_input, refused, paths = refusal_fixture(payload, label, 'existing', incoming.read_bytes())
            before = {name: object_snapshot(path) for name, path in paths.items()}
            result = case.private_operation(label,
                [*command, action, '--method', backend, '--passphrase', str(private_input), str(refused)],
                case.work, environment, inputs, timeout_seconds=parameters['refusal_timeout_seconds'])
            terminal_check(case, label + '-protocol', result)
            after = {name: object_snapshot(path) for name, path in paths.items()}
            case.check(label + '-objects-unchanged', all(protected(before[n], after[n]) for n in paths))
            order[action] = (1 <= result['exit'] <= 255 and result['diagnostics'] == {
                'refusal': True, 'prompt': False, 'signal': False})
        native = native_observation()
        bound = True
        if isolation is not None:
            bound = (native['valid'] and native['all_confined'] and native['all_match'] and native['autostart_disabled']
                     and native['invocations'] == parameters['gpg_invocations'])
        if selection is not None:
            bound = native['valid'] and native['all_match'] and native['queries'] == parameters['openssl_queries']
        case.check('backend-invocations-bound', bound)
        case.check('source-unchanged', protected(original_source, object_snapshot(source)) and sha256_file(fixture) == expected['sha256'])
        trees = {name: observe_tree(case.work / name) for name in ('payload', 'home', 'tmp')}
        case.add_evidence('private-services', trees)
        case.check('private-services-absent', all(item['private'] and not item['sockets'] and not item['errors'] for item in trees.values()))
        case.check('refuse-before-prompt', order)
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
        case.add_evidence('backend-invocations', native if native is not None else native_observation())
    case.check('cleanup-complete', cleanup['clean'])
