"""Installed hybrid age encryption with two independent, case-owned identities."""

import hashlib
import os
from pathlib import Path

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_metadata import recipient_profile
from .age_passphrase import file_observation, remove_private_files, terminal_check
from .installed import installed_candidate, private_environment


PRIVATE_REFERENCE = "import os,sys;os.umask(0o077);os.execv(sys.argv[1],sys.argv[1:])"


def reference(case, inputs, environment, label, argv):
    # Only reference tools get this umask. Product permissions are observed as produced.
    return case.private_operation(label, [inputs.tools['python'], '-c', PRIVATE_REFERENCE, *argv],
                                  case.work, environment, inputs)


def fixture_command(case, inputs, environment, label, argv, assertion):
    result = reference(case, inputs, environment, label, argv)
    if not result['protocol_valid'] or result['status'] != 'completed' or result['exit'] != 0:
        if case.retained:
            case.check(assertion, False, argv=result['argv'], exit_value=result['exit'],
                       duration_ms=result['duration_ms'], log=result['published_log'],
                       failure_reason='timeout' if result['status'] in {'timeout', 'observer-timeout'} else 'assertion')
        case.block('setup', {'capability': 'file.age-pq', 'fixture_operation': label,
                            'protocol_valid': result['protocol_valid'], 'exit': result['exit']})


def age_recipients(case, inputs, identity, state, fixture):
    happy_only = case.recipe['parameters'].get('happy_only') is True
    if identity.system == 'Darwin' and not happy_only:
        raise ValueError('the physical Mac requires a frozen happy-only age recipe')
    if identity.system not in {'Linux', 'FreeBSD', 'DragonFly', 'NetBSD', 'OpenBSD', 'Darwin'}:
        raise ValueError('this age adapter requires an admitted Unix package installation')
    missing = sorted(name for name in ('age', 'age-keygen') if not inputs.tools.get(name))
    if missing:
        case.block('setup', {'capability': 'file.age-pq', 'missing': missing})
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
    descriptors = [os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                   for path in (payload, Path(environment['TMPDIR']), Path(environment['HOME']))]
    source, cipher, rejected = (payload / name for name in ('input.pdf', 'encrypted.age', 'rejected.age'))
    identities = [payload / (name + '.identity') for name in ('alice', 'bob')]
    recipients = [payload / (name + '.recipient') for name in ('alice', 'bob')]
    cleanup = {'clean': False}
    case.cleanup = 'unknown'
    try:
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before private staging')
        atomic_bytes(source, data)
        for name, key, recipient in zip(('alice', 'bob'), identities, recipients):
            fixture_command(case, inputs, environment, name + '-keygen',
                            [inputs.tools['age-keygen'], '-pq', '-o', str(key)], 'recipient-fixtures-ready')
            fixture_command(case, inputs, environment, name + '-recipient',
                            [inputs.tools['age-keygen'], '-y', '-o', str(recipient), str(key)], 'recipient-fixtures-ready')
        key_files = [file_observation(path) for path in identities]
        public_files = [file_observation(path) for path in recipients]
        case.add_evidence('recipient-fixtures', {'identities': [{k: v for k, v in item.items() if k != 'sha256'} for item in key_files],
                                               'recipients': public_files})
        ready = all(item.get('regular') is True for item in key_files + public_files)
        if ready:
            ready = all(path.read_bytes().strip().startswith(b'age1pq1') for path in recipients)
        case.check('recipient-fixtures-ready', ready)
        case.check('identities-private', all(item['private'] for item in key_files))
        case.check('recipients-distinct', public_files[0]['sha256'] != public_files[1]['sha256']
                   and key_files[0]['sha256'] != key_files[1]['sha256'])
        original = {path: sha256_file(path) for path in [source, *identities, *recipients]}
        argv = [binary, 'encrypt', '--type', 'age', '--public-key', str(recipients[0]), '--public-key', str(recipients[1]),
                str(source), str(cipher)]
        result = case.private_operation('age-encrypt', argv, case.work, environment, inputs)
        terminal_check(case, 'encrypt-terminal-protocol', result)
        case.check('encrypt-exit', result['exit'])
        encrypted = file_observation(cipher)
        case.add_evidence('encrypted-file', encrypted)
        case.check('cipher-private', encrypted['private'])
        case.check('ciphertext-nonempty-and-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
        original[cipher] = encrypted['sha256']
        profile = recipient_profile(cipher)
        case.add_evidence('recipient-profile', profile)
        case.check('hybrid-recipient-profile', profile.get('valid') is True and profile.get('hybrid_shapes') is True
                   and profile.get('hybrid_recipients') == 2 and profile.get('other_recipients') == 0
                   and profile.get('grease_stanzas') in (0, 1))
        for name, key in zip(('alice', 'bob'), identities):
            for implementation in ('product', 'reference'):
                destination = payload / (name + '-' + implementation + '.pdf')
                if implementation == 'product':
                    result = case.private_operation(name + '-decrypt',
                        [binary, 'decrypt', '--type', 'age', '--private-key', str(key), str(cipher), str(destination)],
                        case.work, environment, inputs)
                    prefix, match, privacy = name + '-decrypt', name + '-restored-byte-match', name + '-restored-private'
                else:
                    result = reference(case, inputs, environment, name + '-reference',
                        [inputs.tools['age'], '-d', '-i', str(key), '-o', str(destination), str(cipher)])
                    prefix, match, privacy = name + '-reference', name + '-reference-byte-match', name + '-reference-private'
                terminal_check(case, prefix + '-terminal-protocol', result)
                case.check(prefix + '-exit', result['exit'])
                restored = file_observation(destination)
                case.add_evidence(name + '-' + implementation + '-file', restored)
                matching = restored.get('regular') is True and restored.get('sha256') == expected['sha256'] and restored.get('bytes') == len(data)
                case.check(match, matching and destination.read_bytes() == data)
                case.check(privacy, restored['private'])
        if not happy_only:
            key, recipient = payload / 'classical.identity', payload / 'classical.recipient'
            fixture_command(case, inputs, environment, 'classical-keygen',
                            [inputs.tools['age-keygen'], '-pq=false', '-o', str(key)], 'classical-fixture-ready')
            fixture_command(case, inputs, environment, 'classical-recipient',
                            [inputs.tools['age-keygen'], '-y', '-o', str(recipient), str(key)], 'classical-fixture-ready')
            public = recipient.read_bytes().strip() if file_observation(recipient).get('regular') is True else b''
            case.check('classical-fixture-ready', file_observation(key)['private'] and public.startswith(b'age1')
                       and not public.startswith((b'age1pq1', b'age1tagpq1')))
            original.update({path: sha256_file(path) for path in (key, recipient)})
            result = case.private_operation('classical-encrypt',
                [binary, 'encrypt', '--type', 'age', '--public-key', str(recipient), str(source), str(rejected)],
                case.work, environment, inputs)
            terminal_check(case, 'classical-encrypt-terminal-protocol', result)
            case.check('classical-encrypt-exit', result['exit'])
            case.check('classical-diagnostic', result['diagnostics'].get('pq-required') is True)
            case.check('classical-output-absent', not os.path.lexists(rejected))
            staging = sum(len(list(path.glob('.lurker-file-*'))) for path in (payload, Path(environment['TMPDIR']), Path(environment['HOME'])))
            case.add_evidence('private-staging', {'count': staging})
            case.check('private-staging-absent', staging == 0)
        case.check('source-unchanged', all(file_observation(path).get('sha256') == value for path, value in original.items())
                   and sha256_file(fixture) == expected['sha256'])
    finally:
        if not case.retained:
            parts = [remove_private_files(descriptor) for descriptor in descriptors]
            cleanup = {'clean': all(item['clean'] for item in parts), 'payload': parts[0], 'temporary': parts[1], 'home': parts[2]}
        else:
            cleanup = {'clean': False, 'reason': 'retained process ownership requires reconciliation'}
        for descriptor in descriptors:
            os.close(descriptor)
        case.add_evidence('private-file-cleanup', cleanup)
        case.cleanup = 'clean' if cleanup['clean'] else 'unknown'
    case.check('cleanup-complete', cleanup['clean'])
