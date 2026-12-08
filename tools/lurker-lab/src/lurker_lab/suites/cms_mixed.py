"""Installed CMS envelope with two KEM recipients, a shared key and a passphrase."""

from collections import Counter
import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .cms_certificates import certificate_fixtures
from .cms_metadata import envelope_profile
from .cms_recipients import recipient_profile_matches
from .cms_selection import select_provider, verified_selection
from .cms_shared import native_reference, profile_matches as shared_profile_matches
from .gpg_passphrase import restored_file
from .installed import installed_candidate, private_environment
from .private_cleanup import cleanup_private_trees


def mixed_profile_matches(profile, parameters, expected_bytes):
    if profile.get('valid') is not True:
        return False
    recipients = profile.get('recipients', [])
    if Counter(item.get('kind') for item in recipients) != {'kem': 2, 'key': 1, 'password': 1}:
        return False
    groups = {kind: profile | {'recipients': [item for item in recipients if item['kind'] == kind]}
              for kind in ('kem', 'key', 'password')}
    return (recipient_profile_matches(groups['kem'], parameters, expected_bytes)
            and shared_profile_matches(groups['key'], parameters, 'key', expected_bytes)
            and shared_profile_matches(groups['password'], parameters, 'passphrase', expected_bytes))


def cms_mixed(case, inputs, identity, state, fixture):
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
    observation = file_observation(fixture)
    case.add_evidence('pinned-input', observation)
    case.check('pinned-input-match', observation.get('regular') is True and observation.get('bytes') == expected['bytes']
               and observation.get('sha256') == expected['sha256'])
    environment = private_environment(case, inputs)
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    cleanup = {'clean': False}
    case.cleanup = 'unknown'
    try:
        selection = verified_selection(case, inputs, environment, selected)
        environment = selection.environment
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before CMS staging')
        source, cipher, raw_key, password_file = [payload / name for name in ('input.pdf', 'mixed.cms', 'raw.key', 'reference-password')]
        atomic_bytes(source, data)
        recipients, original = certificate_fixtures(case, inputs, environment, selected, payload)
        password, key = secrets.token_urlsafe(32).encode('ascii'), secrets.token_bytes(32)
        atomic_bytes(raw_key, key)
        atomic_bytes(password_file, password + b'\n')
        observations = [file_observation(path) for path in (raw_key, password_file)]
        case.add_evidence('shared-credential-permissions', [{name: value for name, value in item.items() if name != 'sha256'} for item in observations])
        case.check('shared-credentials-private', all(item['private'] for item in observations) and len(key) == 32 and len(password) >= 16)
        original.update({source: expected['sha256'], raw_key: sha256_file(raw_key), password_file: sha256_file(password_file)})
        flags = ['--passphrase', '--key-file', str(raw_key)]
        flags += [flag for person in ('alice', 'bob') for flag in ('--public-key', str(recipients[person]['certificate']))]
        result = case.private_terminal_operation('encrypt', [binary, 'encrypt', '--type', 'openssl', *flags, str(source), str(cipher)],
            case.work, environment, inputs, ['Passphrase: ', 'Confirm passphrase: '], [password, password])
        terminal_check(case, 'encrypt-terminal-protocol', result)
        case.check('encrypt-exit', result['exit'])
        encrypted = file_observation(cipher)
        case.add_evidence('encrypted-file', encrypted)
        case.check('cipher-private', encrypted['private'])
        case.check('cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
        original[cipher] = encrypted['sha256']
        profile = envelope_profile(cipher)
        case.add_evidence('cms-mixed-profile', profile)
        case.check('cms-mixed-profile', mixed_profile_matches(profile, case.recipe['parameters'], len(data)))
        for name in ('alice', 'bob', 'key', 'passphrase'):
            destination = payload / (name + '.pdf')
            certificate = None
            if name in recipients:
                mode, credential, certificate = 'recipient', recipients[name]['key'], recipients[name]['certificate']
                flags, prompts, entered = ['--private-key', str(credential), '--certificate', str(certificate)], [], []
            elif name == 'key':
                mode, credential = 'key', raw_key
                flags, prompts, entered = ['--key-file', str(raw_key)], [], []
            else:
                mode, credential = 'passphrase', password_file
                flags, prompts, entered = ['--passphrase'], ['Passphrase: '], [password]
            result = case.private_terminal_operation(name + '-decrypt', [binary, 'decrypt', '--type', 'openssl', *flags, str(cipher), str(destination)],
                                                     case.work, environment, inputs, prompts, entered)
            terminal_check(case, name + '-decrypt-terminal-protocol', result)
            case.check(name + '-decrypt-exit', result['exit'])
            restored_file(case, name + '-restored-file', destination, expected, data, name + '-restored-byte-match', name + '-restored-private')
            destination = payload / (name + '-reference.pdf')
            result, proof = native_reference(case, inputs, environment, selected['library'], name + '-reference',
                                            credential, mode, cipher, destination, certificate=certificate)
            terminal_check(case, name + '-reference-terminal-protocol', result)
            case.check(name + '-reference-exit', result['exit'])
            case.check(name + '-reference-proof', proof)
            restored_file(case, name + '-reference-file', destination, expected, data, name + '-reference-byte-match', name + '-reference-private')
        if not happy_only:
            wrong = secrets.token_urlsafe(32).encode('ascii')
            if wrong == password:
                raise ValueError('private case credentials unexpectedly match')
            destination = payload / 'wrong.pdf'
            result = case.private_terminal_operation('wrong-decrypt', [binary, 'decrypt', '--type', 'openssl', '--passphrase', str(cipher), str(destination)],
                                                     case.work, environment, inputs, ['Passphrase: '], [wrong])
            terminal_check(case, 'wrong-decrypt-terminal-protocol', result)
            case.check('wrong-decrypt-exit', result['exit'])
            case.check('wrong-passphrase-diagnostic', any(result['diagnostics'].get(name) is True for name in ('unlock', 'authentication')))
            case.check('wrong-output-absent', not os.path.lexists(destination))
            count = sum(len(list(path.glob('.lurker-file-*'))) for path in (payload, Path(environment['HOME']), Path(environment['TMPDIR'])))
            case.add_evidence('private-staging', {'count': count})
            case.check('private-staging-absent', count == 0)
        proof = selection.observation()
        case.add_evidence('cms-invocations', proof)
        case.check('cms-invocations-bound', proof['valid'] and proof['all_match'] and proof['queries'] == case.recipe['parameters']['openssl_queries'])
        case.check('reference-tools-bound', sha256_file(selected['executable']) == selected['sha256']
                   and sha256_file(selected['library']['path']) == selected['library']['sha256'])
        case.check('source-unchanged', sha256_file(fixture) == expected['sha256']
                   and all(file_observation(path).get('sha256') == value for path, value in original.items()))
    finally:
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
        if not cleanup['clean'] and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
    case.check('cleanup-complete', cleanup['clean'])
