"""Installed CLI fingerprint and two-file PQ recipient encryption in isolation."""

import hashlib
import os
from pathlib import Path
import stat

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .age_recipients import reference
from .gpg_passphrase import restored_file
from .gpg_recipient_metadata import recipient_profile
from .gpg_recipients_fixture import GnuPGRecipients, PRIVATE_STDOUT
from .installed import installed_candidate
from .private_cleanup import cleanup_private_trees


def listed_fingerprint(path, fingerprint):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as incoming:
            info = os.fstat(incoming.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536 or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return False
            rows = incoming.read(65537).decode('utf-8').splitlines()
            return sum(row.split('\t', 1)[0] == fingerprint for row in rows) == 1
    except (OSError, UnicodeError):
        return False


def gpg_recipients(case, inputs, identity, state, fixture):
    if identity.system == 'Darwin' and case.recipe['parameters'].get('happy_only') is not True:
        raise ValueError('the physical Mac requires a frozen happy-only file recipe')
    if os.geteuid() == 0 or not inputs.tools.get('gpg'):
        case.block('setup', {'capability': 'login-user-gnupg-pq', 'available': False})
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
        recipients = GnuPGRecipients(case, inputs)
        proof = recipients.prepare()
        case.add_evidence('recipient-fixtures', proof)
        case.check('recipient-fixtures-ready', proof['root_private'] and proof['agents_live'])
        case.check('recipient-keyrings-distinct', proof['distinct'])
        case.check('recipient-keys-private', proof['private_keys'])
        alice = recipients.realms['alice'].environment
        listing = recipients.root / 'listed-keys'
        result = case.private_operation('keys-list', [inputs.tools['python'], '-c', PRIVATE_STDOUT, str(listing),
                                        binary, 'keys', '--type', 'gnupg'], case.work, alice, inputs)
        terminal_check(case, 'keys-list-terminal-protocol', result)
        case.check('keys-list-exit', result['exit'])
        fingerprint = recipients.profiles['alice']['fingerprint']
        case.check('listed-primary-fingerprint', listed_fingerprint(listing, fingerprint))
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before recipient staging')
        source = payload / 'input.pdf'
        atomic_bytes(source, data)
        original = {path: sha256_file(path) for path in (source, *recipients.public.values())}
        for run, people in (('fingerprint', ('alice',)), ('public-files', ('alice', 'bob'))):
            cipher = payload / (run + '.gpg')
            flags = ['--public-key', fingerprint] if run == 'fingerprint' else [
                '--public-key', str(recipients.public['alice']), '--public-key', str(recipients.public['bob'])]
            environment = alice if run == 'fingerprint' else recipients.realms['empty'].environment
            result = case.private_operation(run + '-encrypt', [binary, 'encrypt', '--type', 'gnupg', *flags,
                                            str(source), str(cipher)], case.work, environment, inputs)
            terminal_check(case, run + '-encrypt-terminal-protocol', result)
            case.check(run + '-encrypt-exit', result['exit'])
            encrypted = file_observation(cipher)
            case.add_evidence(run + '-encrypted-file', encrypted)
            case.check(run + '-cipher-private', encrypted['private'])
            case.check(run + '-cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
            original[cipher] = encrypted['sha256']
            profile = recipient_profile(cipher)
            case.add_evidence(run + '-packet-profile', profile)
            case.check(run + '-recipient-profile', profile.get('valid') is True and profile.get('all_post_quantum') is True
                       and not profile.get('symmetric_keys') and len(profile.get('recipients', [])) == len(people)
                       and profile.get('encrypted_data_cipher') in (None, 9))
            for person in people:
                prefix = run + '-' + person
                environment = recipients.realms[person].environment
                destination, upstream = [payload / (prefix + suffix) for suffix in ('-restored.pdf', '-reference.pdf')]
                result = case.private_operation(prefix + '-decrypt', [binary, 'decrypt', '--type', 'gnupg',
                                                str(cipher), str(destination)], case.work, environment, inputs)
                terminal_check(case, prefix + '-decrypt-terminal-protocol', result)
                case.check(prefix + '-decrypt-exit', result['exit'])
                restored_file(case, prefix + '-restored-file', destination, expected, data,
                              prefix + '-restored-byte-match', prefix + '-restored-private')
                result = reference(case, inputs, environment, prefix + '-reference', [*recipients.native(person),
                                   '--pinentry-mode', 'cancel', '--status-fd', '1', '--output', str(upstream), '--decrypt', str(cipher)])
                terminal_check(case, prefix + '-reference-terminal-protocol', result)
                case.check(prefix + '-reference-exit', result['exit'])
                restored_file(case, prefix + '-reference-file', upstream, expected, data,
                              prefix + '-reference-byte-match', prefix + '-reference-private')
                case.check(prefix + '-reference-cipher-profile', any(value is True for value in result['diagnostics'].values()))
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
