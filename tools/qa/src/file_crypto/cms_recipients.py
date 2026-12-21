"""Installed two-certificate CMS case, with independent native restorations."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .file_catalog import require_file_recipe
from .cms_certificates import certificate_fixtures
from .cms_metadata import envelope_profile
from .cms_selection import select_provider, verified_selection
from .cms_shared import native_reference
from .gpg_passphrase import restored_file
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees


def recipient_profile_matches(profile, parameters, expected_bytes):
    if (profile.get('valid') is not True or profile.get('encrypted_bytes') != expected_bytes
            or any(profile.get(name) != value for name, value in parameters['content_profile'].items())):
        return False
    recipients = profile.get('recipients', [])
    expected = parameters['certificate_profiles']
    if len(recipients) != 2 or {item.get('kind') for item in recipients} != {'rsa', 'ecdh'}:
        return False
    return all(item.get('identifier_bytes', 0) > 0
               and all(item.get(name) == value for name, value in expected[item['kind']].items())
               for item in recipients)


def cms_recipients(case, inputs, identity, state, fixture):
    require_file_recipe(case.recipe, identity, 'E07')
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
        source, cipher = payload / 'input.pdf', payload / 'recipients.cms'
        atomic_bytes(source, data)
        recipients, original = certificate_fixtures(case, inputs, environment, selected, payload)
        original[source] = expected['sha256']
        flags = [flag for person in ('alice', 'bob') for flag in ('--recipient', str(recipients[person]['certificate']))]
        result = case.private_operation('encrypt', [binary, 'encrypt', '--method', 'openssl', *flags, str(source), str(cipher)],
                                        case.work, environment, inputs)
        terminal_check(case, 'encrypt-terminal-protocol', result)
        case.check('encrypt-exit', result['exit'])
        encrypted = file_observation(cipher)
        case.add_evidence('encrypted-file', encrypted)
        case.check('cipher-private', encrypted['private'])
        case.check('cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
        original[cipher] = encrypted['sha256']
        profile = envelope_profile(cipher)
        case.add_evidence('cms-recipient-profile', profile)
        case.check('cms-recipient-profile', recipient_profile_matches(profile, case.recipe['parameters'], len(data)))
        for person, credential in recipients.items():
            destination = payload / (person + '.pdf')
            # Use the RSA key alone. Supply the matching certificate with the EC key.
            certificate = [] if person == 'alice' else ['--certificate', str(credential['certificate'])]
            result = case.private_operation(person + '-decrypt', [binary, 'decrypt', '--method', 'openssl', '--private-key', str(credential['key']),
                *certificate, str(cipher), str(destination)], case.work, environment, inputs)
            terminal_check(case, person + '-decrypt-terminal-protocol', result)
            case.check(person + '-decrypt-exit', result['exit'])
            restored_file(case, person + '-restored-file', destination, expected, data, person + '-restored-byte-match', person + '-restored-private')
            destination = payload / (person + '-reference.pdf')
            result, proof = native_reference(case, inputs, environment, selected['library'], person + '-reference',
                                            credential['key'], 'recipient', cipher, destination, certificate=credential['certificate'])
            terminal_check(case, person + '-reference-terminal-protocol', result)
            case.check(person + '-reference-exit', result['exit'])
            case.check(person + '-reference-proof', proof)
            restored_file(case, person + '-reference-file', destination, expected, data, person + '-reference-byte-match', person + '-reference-private')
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
