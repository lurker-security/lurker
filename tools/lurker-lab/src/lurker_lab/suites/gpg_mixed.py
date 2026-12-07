"""Installed mixed GnuPG envelope with isolated recipients and shared credentials."""

import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .gpg_passphrase import PRIVATE_STDIN, restored_file
from .gpg_recipient_metadata import recipient_profile
from .gpg_recipient_restore import restore_recipient
from .gpg_recipients_fixture import GnuPGRecipients
from .installed import installed_candidate
from .private_cleanup import cleanup_private_trees


def gpg_mixed(case, inputs, identity, state, fixture):
    happy_only = case.recipe['parameters'].get('happy_only') is True
    if identity.system == 'Darwin' and not happy_only:
        raise ValueError('the physical Mac requires a frozen happy-only file recipe')
    if os.geteuid() == 0 or not inputs.tools.get('gpg'):
        case.block('setup', {'capability': 'login-user-gnupg-pq-and-passphrase', 'available': False})
    binary = installed_candidate(case, state)
    expected, fixture = case.recipe['parameters']['input'], Path(fixture)
    if not fixture.is_file():
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    recipients = None
    closed, cleanup = {'clean': False}, {'clean': False}
    case.cleanup = 'unknown'
    try:
        recipients = GnuPGRecipients(case, inputs, accepted_agent_exits=tuple(case.recipe['parameters']['gpg_agent_exit_codes']))
        proof = recipients.prepare()
        case.add_evidence('recipient-fixtures', proof)
        case.check('recipient-fixtures-ready', proof['root_private'] and proof['agents_live'])
        case.check('recipient-keyrings-distinct', proof['distinct'])
        case.check('recipient-keys-private', proof['private_keys'])
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before mixed envelope staging')
        source, keyfile, cipher = [payload / name for name in ('input.pdf', 'shared-keyfile', 'mixed.gpg')]
        credentials = [secrets.token_urlsafe(32).encode('ascii') for _ in range(3 if not happy_only else 2)]
        if len(set(credentials)) != len(credentials):
            raise ValueError('mixed case credentials unexpectedly match')
        atomic_bytes(source, data)
        atomic_bytes(keyfile, credentials[0] + b'\n' + credentials[1] + b'\n\x00ignored trailing bytes\n')
        key_proof = file_observation(keyfile)
        case.add_evidence('keyfile-permissions', {name: value for name, value in key_proof.items() if name != 'sha256'})
        case.check('keyfile-private', key_proof['private'])
        original = {path: sha256_file(path) for path in (source, keyfile, *recipients.public.values())}
        empty = recipients.realms['empty'].environment
        result = case.private_operation('mixed-encrypt', [binary, 'encrypt', '--type', 'gnupg', '--public-key',
                                        str(recipients.public['alice']), '--public-key', str(recipients.public['bob']),
                                        '--key-file', str(keyfile), str(source), str(cipher)], case.work, empty, inputs)
        terminal_check(case, 'mixed-encrypt-terminal-protocol', result)
        case.check('mixed-encrypt-exit', result['exit'])
        encrypted = file_observation(cipher)
        case.add_evidence('mixed-encrypted-file', encrypted)
        case.check('mixed-cipher-private', encrypted['private'])
        case.check('mixed-cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
        original[cipher] = encrypted['sha256']
        profile = recipient_profile(cipher)
        case.add_evidence('mixed-packet-profile', profile)
        symmetric = profile.get('symmetric_keys', [])
        case.check('mixed-recipient-profile', profile.get('valid') is True and profile.get('all_post_quantum') is True
                   and len(profile.get('recipients', [])) == 2 and len(symmetric) == 1
                   and all(symmetric[0].get(name) == value for name, value in case.recipe['parameters']['gpg_profile'].items())
                   and symmetric[0].get('wrapped_session_key_bytes', 0) > 0 and profile.get('encrypted_data_cipher') in (None, 9))
        for person in ('alice', 'bob'):
            restore_recipient(case, inputs, binary, recipients, person, 'mixed-' + person, cipher, payload, expected, data)
        for name in ('shared-file', 'shared-passphrase'):
            destination = payload / (name + '-restored.pdf')
            if name == 'shared-file':
                result = case.private_operation(name + '-decrypt', [binary, 'decrypt', '--type', 'gnupg', '--key-file',
                                                str(keyfile), str(cipher), str(destination)], case.work, empty, inputs)
            else:
                result = case.private_terminal_operation(name + '-decrypt', [binary, 'decrypt', '--type', 'gnupg', '--passphrase',
                                                         str(cipher), str(destination)], case.work, empty, inputs,
                                                         ['Passphrase: '], [credentials[0]])
            terminal_check(case, name + '-decrypt-terminal-protocol', result)
            case.check(name + '-decrypt-exit', result['exit'])
            restored_file(case, name + '-restored-file', destination, expected, data,
                          name + '-restored-byte-match', name + '-restored-private')
        upstream = payload / 'shared-reference.pdf'
        result = case.private_operation('shared-reference', [inputs.tools['python'], '-c', PRIVATE_STDIN, str(keyfile),
                                        *recipients.native('empty'), '--no-tty', '--no-symkey-cache', '--pinentry-mode', 'loopback',
                                        '--passphrase-fd', '0', '--status-fd', '1', '--output', str(upstream), '--decrypt', str(cipher)],
                                        case.work, empty, inputs)
        terminal_check(case, 'shared-reference-terminal-protocol', result)
        case.check('shared-reference-exit', result['exit'])
        restored_file(case, 'shared-reference-file', upstream, expected, data, 'shared-reference-byte-match', 'shared-reference-private')
        case.check('shared-reference-cipher-profile', any(value is True for value in result['diagnostics'].values()))
        if not happy_only:
            destination = payload / 'wrong-passphrase.pdf'
            result = case.private_terminal_operation('wrong-decrypt', [binary, 'decrypt', '--type', 'gnupg', '--passphrase',
                                                     str(cipher), str(destination)], case.work, empty, inputs,
                                                     ['Passphrase: '], [credentials[2]])
            terminal_check(case, 'wrong-decrypt-terminal-protocol', result)
            case.check('wrong-decrypt-exit', result['exit'])
            case.check('wrong-passphrase-diagnostic', result['diagnostics'].get('wrong-passphrase') is True)
            case.check('wrong-output-absent', not os.path.lexists(destination))
            count = sum(len(list(root.glob('.lurker-file-*'))) for root in
                        (payload, recipients.root / 'tmp', *(Path(realm.environment['HOME']) for realm in recipients.realms.values())))
            case.add_evidence('private-staging', {'count': count})
            case.check('private-staging-absent', count == 0)
        proofs = {name: realm.observation() for name, realm in recipients.realms.items()}
        case.add_evidence('gpg-invocations', proofs)
        case.check('gpg-invocations-confined', all(proof['valid'] and proof['all_confined'] and proof['all_match']
                   and proof['autostart_disabled'] and proof['invocations'] == case.recipe['parameters']['gpg_invocations'][name]
                   for name, proof in proofs.items()))
        case.check('source-unchanged', sha256_file(fixture) == expected['sha256']
                   and all(file_observation(path).get('sha256') == value for path, value in original.items()))
    finally:
        if recipients is not None:
            closed = recipients.close()
            case.add_evidence('recipient-agent-close', closed)
        cleanup = cleanup_private_trees(case)
        case.add_evidence('private-file-cleanup', cleanup)
        clean = closed['clean'] and cleanup['clean']
        case.cleanup = 'clean' if clean else 'unknown'
        if not clean and not case.retained:
            case.retained.append({'kind': 'private-fixture', 'path': str(case.work), 'reason': 'ownership'})
    case.check('agents-closed', closed['clean'])
    case.check('cleanup-complete', cleanup['clean'])
