"""Installed per-backend truncated-input rejection with no plaintext publication."""

import hashlib
import os
from pathlib import Path
import secrets
import stat

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .cms_selection import select_provider, verified_selection
from .file_objects import LIMIT, object_snapshot
from .file_output import staging_observation
from .file_truncated_recipe import TRUNCATIONS
from .gpg_isolation import GnuPGIsolation
from .installed import installed_candidate, private_environment
from .private_cleanup import cleanup_private_trees, observe_tree


def truncated_length(name, length):
    if type(length) is not int or not 64 < length <= LIMIT:
        raise ValueError('truncation requires a bounded nonempty baseline ciphertext')
    if name not in TRUNCATIONS:
        raise ValueError('truncation is not in the frozen vector set')
    return {'prefix-eight': 8, 'half': length // 2, 'last-byte': length - 1}[name]


def private_regular(observed):
    return (observed.get('valid') is True and observed.get('kind') == 'regular'
            and observed.get('links') == 1 and observed.get('uid') == os.getuid()
            and stat.S_IMODE(observed.get('mode', 0)) == 0o600)


def file_truncated(case, inputs, identity, state, fixture):
    parameters = case.recipe['parameters']
    backend = parameters['backend']
    if backend not in {'age', 'gnupg', 'openssl'} or case.recipe['key'].split('/')[2] != backend:
        raise ValueError('truncated case backend differs from its frozen variant')
    mac_policy = case.recipe['host'] == 'macos'
    if parameters.get('negative_tests_permitted') is not (not mac_policy):
        raise ValueError('truncated case negative policy differs from its host')
    if identity.system == 'Darwin' and not mac_policy:
        raise ValueError('physical Mac cannot execute a negative file recipe')
    if parameters['truncations'] != list(TRUNCATIONS):
        raise ValueError('truncated case vectors differ from the frozen selection')
    if mac_policy:
        case.block('setup', {'capability': 'intentional-negative-file-tests', 'available': False,
                             'policy': 'physical-mac-happy-only'})
    selected = select_provider(inputs) if backend == 'openssl' else None
    if os.geteuid() == 0 or not inputs.tools.get('python') or (backend == 'gnupg' and not inputs.tools.get('gpg')):
        case.block('setup', {'capability': 'login-user-' + backend, 'available': False})
    if backend == 'openssl' and selected is None:
        case.block('setup', {'capability': 'file.cms-shared', 'available': False})
    binary = installed_candidate(case, state)
    expected, fixture = parameters['input'], Path(fixture)
    if not fixture.is_file():
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    environment = private_environment(case, inputs)
    selection = verified_selection(case, inputs, environment, selected) if selected is not None else None
    isolation = GnuPGIsolation(case, inputs, environment) if backend == 'gnupg' else None
    if selection is not None:
        environment = selection.environment
    if isolation is not None:
        environment = isolation.environment
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    source, cipher, restored = [payload / name for name in ('input.pdf', 'encrypted', 'restored.pdf')]
    case.cleanup = 'unknown'
    try:
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before private staging')
        atomic_bytes(source, data)
        originals = {source: object_snapshot(source)}
        credential = secrets.token_urlsafe(32).encode('ascii')
        result = case.private_terminal_operation('encrypt',
            [binary, 'encrypt', '--type', backend, '--passphrase', str(source), str(cipher)],
            case.work, environment, inputs, ['Passphrase: ', 'Confirm passphrase: '], [credential, credential])
        terminal_check(case, 'encrypt-terminal-protocol', result)
        case.check('encrypt-exit', result['exit'])
        encrypted = object_snapshot(cipher)
        case.add_evidence('encrypted-file', encrypted)
        case.check('cipher-private', private_regular(encrypted))
        case.check('cipher-nonempty-and-distinct', 64 < encrypted['bytes'] <= LIMIT and encrypted['sha256'] != expected['sha256'])
        originals[cipher] = encrypted
        encoded = cipher.read_bytes()
        if len(encoded) != encrypted['bytes'] or hashlib.sha256(encoded).hexdigest() != encrypted['sha256']:
            raise ValueError('baseline ciphertext changed before truncation')
        result = case.private_terminal_operation('baseline-decrypt',
            [binary, 'decrypt', '--type', backend, '--passphrase', str(cipher), str(restored)],
            case.work, environment, inputs, ['Passphrase: '], [credential])
        terminal_check(case, 'baseline-decrypt-terminal-protocol', result)
        case.check('baseline-decrypt-exit', result['exit'])
        plain = object_snapshot(restored)
        case.add_evidence('baseline-restored-file', plain)
        case.check('baseline-restored-byte-match', plain.get('kind') == 'regular' and plain.get('sha256') == expected['sha256']
                   and plain.get('bytes') == len(data) and restored.read_bytes() == data)
        case.check('baseline-restored-private', private_regular(plain))
        case.check('baseline-inputs-unchanged', all(object_snapshot(path) == value for path, value in originals.items()))
        originals[restored] = plain
        for name in parameters['truncations']:
            damaged, destination = payload / (name + '.encrypted'), payload / (name + '.pdf')
            length = truncated_length(name, len(encoded))
            atomic_bytes(damaged, encoded[:length])
            observed = object_snapshot(damaged)
            case.add_evidence(name + '-fixture', {'baseline_bytes': len(encoded), 'truncated_bytes': length, 'file': observed})
            case.check(name + '-fixture-ready', private_regular(observed) and observed['bytes'] == length
                       and 0 < length < len(encoded) and damaged.read_bytes() == encoded[:length] and not os.path.lexists(destination))
            originals[damaged] = observed
            result = case.private_terminal_operation(name + '-decrypt',
                [binary, 'decrypt', '--type', backend, '--passphrase', str(damaged), str(destination)],
                case.work, environment, inputs, ['Passphrase: '], [credential])
            terminal_check(case, name + '-decrypt-terminal-protocol', result)
            case.check(name + '-decrypt-exit', result['exit'])
            case.check(name + '-diagnostic', any(value is True for value in result['diagnostics'].values()))
            output = object_snapshot(destination)
            case.add_evidence(name + '-destination', output)
            case.check(name + '-destination-absent', output == {'valid': True, 'kind': 'absent'} and not os.path.lexists(destination))
            staging = staging_observation(case)
            case.add_evidence(name + '-staging', staging)
            case.check(name + '-staging-absent', staging['valid'] and staging['count'] == 0)
            unchanged = {str(index): object_snapshot(path) == value for index, (path, value) in enumerate(originals.items())}
            case.add_evidence(name + '-input-preservation', {'unchanged': unchanged})
            case.check(name + '-inputs-unchanged', all(unchanged.values()) and sha256_file(fixture) == expected['sha256'])
        native, bound = {'kind': 'embedded-age'}, True
        if isolation is not None:
            native = isolation.observation()
            bound = (native['valid'] and native['all_confined'] and native['all_match'] and native['autostart_disabled']
                     and native['invocations'] == parameters['gpg_invocations'])
        if selection is not None:
            native = selection.observation()
            bound = native['valid'] and native['all_match'] and native['queries'] == parameters['openssl_queries']
        case.add_evidence('backend-invocations', native)
        case.check('backend-invocations-bound', bound)
        case.check('source-unchanged', all(object_snapshot(path) == value for path, value in originals.items())
                   and sha256_file(fixture) == expected['sha256'])
        trees = {name: observe_tree(case.work / name) for name in ('payload', 'home', 'tmp')}
        case.add_evidence('private-services', trees)
        case.check('private-services-absent', all(item['private'] and not item['sockets'] and not item['errors'] for item in trees.values()))
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
    case.check('cleanup-complete', cleanup['clean'])
