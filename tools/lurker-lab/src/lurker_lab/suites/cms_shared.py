"""Installed CMS passphrase and interoperable raw/hex shared-key cases."""

import hashlib
import json
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes, atomic_json, reject_constant, sha256_file, unique_object
from .age_passphrase import file_observation, terminal_check
from .cms_metadata import envelope_profile
from .cms_reference import private_bytes
from .cms_selection import CMSSelection, select_provider
from .gpg_passphrase import restored_file
from .installed import installed_candidate, private_environment
from .private_cleanup import cleanup_private_trees


def native_reference(case, inputs, environment, library, label, credential, mode, cipher, destination):
    request_path, observation_path = [case.work / (label + suffix) for suffix in ('-request.json', '-observation.json')]
    request = {'schema': 1, 'library': library, 'action': 'decrypt', 'mode': mode, 'credential': str(credential),
               'input': str(cipher), 'output': str(destination), 'observation': str(observation_path)}
    atomic_json(request_path, request)
    request_digest = sha256_file(request_path)
    code = 'import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.cms_reference import main;raise SystemExit(main())'
    result = case.private_operation(label, [inputs.tools['python'], '-c', code, str(inputs.tools_archive), str(request_path)],
                                    case.work, environment, inputs)
    proof, valid = None, False
    if result['protocol_valid'] and result['status'] == 'completed' and result['exit'] == 0:
        try:
            proof = json.loads(private_bytes(observation_path, 8192), object_pairs_hook=unique_object, parse_constant=reject_constant)
            output = file_observation(destination)
            valid = (set(proof) == {'schema', 'request_sha256', 'library', 'action', 'mode', 'input_bytes', 'output_bytes', 'output_sha256'}
                     and type(proof['schema']) is int and proof['schema'] == 1 and proof['request_sha256'] == request_digest
                     and proof['library'] == library and proof['action'] == 'decrypt' and proof['mode'] == mode
                     and proof['input_bytes'] == cipher.stat().st_size and proof['output_bytes'] == output.get('bytes')
                     and proof['output_sha256'] == output.get('sha256') and sha256_file(request_path) == request_digest)
        except (OSError, ValueError, KeyError, TypeError):
            proof = None
    # Persist only a validated public reference record. Never echo malformed data.
    case.add_evidence(label + '-proof', {'valid': valid, 'observation': proof if valid else None})
    return result, valid


def profile_matches(profile, parameters, mode, expected_bytes):
    if (profile.get('valid') is not True or profile.get('encrypted_bytes') != expected_bytes
            or any(profile.get(name) != value for name, value in parameters['content_profile'].items())
            or len(profile.get('recipients', [])) != 1):
        return False
    recipient = profile['recipients'][0]
    required = parameters['password_profile'] if mode == 'passphrase' else parameters['key_profile']
    if any(recipient.get(name) != value for name, value in required.items()):
        return False
    if mode == 'passphrase':
        return recipient.get('salt_bytes', 0) >= 8 and recipient.get('wrapped_key_bytes', 0) > 0
    return recipient.get('identifier_bytes', 0) > 0


def cms_shared(case, inputs, identity, state, fixture):
    happy_only = case.recipe['parameters'].get('happy_only') is True
    if identity.system == 'Darwin' and not happy_only:
        raise ValueError('the physical Mac requires a frozen happy-only CMS recipe')
    selected = select_provider(inputs)
    if os.geteuid() == 0 or selected is None:
        case.block('setup', {'capability': 'file.cms-shared', 'native_reference_available': False})
    binary = installed_candidate(case, state)
    expected, fixture = case.recipe['parameters']['input'], Path(fixture)
    if not fixture.is_file():
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    environment = private_environment(case, inputs)
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    cleanup = {'clean': False}
    case.cleanup = 'unknown'
    try:
        version = case.operation('cms-provider-version', [selected['executable'], 'version'], case.work, environment, timeout_seconds=10)
        version_fields = Path(version['log']).read_text().split() if version['status'] == 'completed' and version['exit'] == 0 else []
        matches = (len(version_fields) >= 2 and version_fields[:2] == ['OpenSSL', selected['library']['version']]
                   and sha256_file(selected['executable']) == selected['sha256'])
        if not matches and not case.retained:
            case.block('setup', {'capability': 'file.cms-shared', 'native_executable_version_matches': False})
        case.add_evidence('cms-provider', selected)
        case.check('cms-provider-match', matches, failure_reason='timeout' if case.retained else 'assertion')
        selection = CMSSelection(case, inputs, environment, selected)
        environment = selection.environment
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before CMS staging')
        source, password_file, raw_key, hex_key = [payload / name for name in ('input.pdf', 'reference-password', 'raw.key', 'hex.key')]
        password, key = secrets.token_urlsafe(32).encode('ascii'), secrets.token_bytes(32)
        atomic_bytes(source, data)
        atomic_bytes(password_file, password + b'\n')
        atomic_bytes(raw_key, key)
        atomic_bytes(hex_key, key.hex().upper().encode('ascii') + b'\r\n')
        credential_paths = [password_file, raw_key, hex_key]
        invalid_key = payload / 'invalid.key'
        if not happy_only:
            atomic_bytes(invalid_key, key[:31])
            credential_paths.append(invalid_key)
        credentials = [file_observation(path) for path in credential_paths]
        case.add_evidence('credential-permissions', [{name: value for name, value in item.items() if name != 'sha256'} for item in credentials])
        case.check('credentials-private', all(item['private'] for item in credentials))
        original = {path: sha256_file(path) for path in [source, *credential_paths]}
        for run, mode, encryption_key, restores in (('passphrase', 'passphrase', None, ('passphrase',)),
                                                   ('raw-key', 'key', raw_key, ('raw', 'hex')), ('hex-key', 'key', hex_key, ('raw', 'hex'))):
            cipher = payload / (run + '.cms')
            flags = ['--passphrase'] if mode == 'passphrase' else ['--key-file', str(encryption_key)]
            result = case.private_terminal_operation(run + '-encrypt', [binary, 'encrypt', '--type', 'openssl', *flags, str(source), str(cipher)],
                case.work, environment, inputs, ['Passphrase: ', 'Confirm passphrase: '] if mode == 'passphrase' else [],
                [password, password] if mode == 'passphrase' else [])
            terminal_check(case, run + '-encrypt-terminal-protocol', result)
            case.check(run + '-encrypt-exit', result['exit'])
            encrypted = file_observation(cipher)
            case.add_evidence(run + '-encrypted-file', encrypted)
            case.check(run + '-cipher-private', encrypted['private'])
            case.check(run + '-cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
            original[cipher] = encrypted['sha256']
            profile = envelope_profile(cipher)
            case.add_evidence(run + '-profile', profile)
            case.check(run + '-cms-profile', profile_matches(profile, case.recipe['parameters'], mode, len(data)))
            for credential in restores:
                prefix, destination = run + '-' + credential, payload / (run + '-' + credential + '.pdf')
                flags = ['--passphrase'] if credential == 'passphrase' else ['--key-file', str(raw_key if credential == 'raw' else hex_key)]
                result = case.private_terminal_operation(prefix + '-decrypt', [binary, 'decrypt', '--type', 'openssl', *flags, str(cipher), str(destination)],
                    case.work, environment, inputs, ['Passphrase: '] if credential == 'passphrase' else [], [password] if credential == 'passphrase' else [])
                terminal_check(case, prefix + '-decrypt-terminal-protocol', result)
                case.check(prefix + '-decrypt-exit', result['exit'])
                restored_file(case, prefix + '-restored-file', destination, expected, data, prefix + '-restored-byte-match', prefix + '-restored-private')
            destination = payload / (run + '-reference.pdf')
            result, proof = native_reference(case, inputs, environment, selected['library'], run + '-reference',
                                            password_file if mode == 'passphrase' else raw_key, mode, cipher, destination)
            terminal_check(case, run + '-reference-terminal-protocol', result)
            case.check(run + '-reference-exit', result['exit'])
            case.check(run + '-reference-proof', proof)
            restored_file(case, run + '-reference-file', destination, expected, data, run + '-reference-byte-match', run + '-reference-private')
        if not happy_only:
            destination = payload / 'invalid-key.cms'
            result = case.private_operation('invalid-key', [binary, 'encrypt', '--type', 'openssl', '--key-file', str(invalid_key), str(source), str(destination)],
                                            case.work, environment, inputs)
            terminal_check(case, 'invalid-key-terminal-protocol', result)
            case.check('invalid-key-exit', result['exit'])
            case.check('invalid-key-diagnostic', result['diagnostics'].get('key-length') is True)
            case.check('invalid-key-output-absent', not os.path.lexists(destination))
            count = sum(len(list(path.glob('.lurker-file-*'))) for path in (payload, Path(environment['HOME']), Path(environment['TMPDIR'])))
            case.add_evidence('private-staging', {'count': count})
            case.check('private-staging-absent', count == 0)
        proof = selection.observation()
        case.add_evidence('cms-invocations', proof)
        case.check('cms-invocations-bound', proof['valid'] and proof['all_match'] and proof['queries'] == case.recipe['parameters']['openssl_queries'])
        case.check('source-unchanged', sha256_file(fixture) == expected['sha256']
                   and all(file_observation(path).get('sha256') == value for path, value in original.items()))
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
    case.check('cleanup-complete', cleanup['clean'])
