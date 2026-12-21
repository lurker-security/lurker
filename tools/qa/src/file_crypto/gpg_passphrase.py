"""Installed GnuPG passphrase and first-line keyfile round trips in isolation."""

import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes, sha256_file
from .age_passphrase import file_observation, terminal_check
from .file_catalog import GPG_AES_STATUSES, require_file_recipe
from .gpg_isolation import GnuPGIsolation
from .gpg_metadata import symmetric_profile
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees, observe_tree


PRIVATE_STDIN = 'import os,sys;fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW);os.dup2(fd,0);os.close(fd);os.umask(0o077);os.execv(sys.argv[2],sys.argv[2:])'


def restored_file(case, label, path, expected, data, match, privacy):
    observed = file_observation(path)
    case.add_evidence(label, observed)
    same = observed.get('regular') is True and observed.get('sha256') == expected['sha256'] and observed.get('bytes') == len(data)
    case.check(match, same and path.read_bytes() == data)
    case.check(privacy, observed['private'])


def check_gpg_reference(case, name, result, path, expected, data):
    prefix = name + '-reference-'
    terminal_check(case, prefix + 'terminal-protocol', result)
    case.check(prefix + 'exit', result['exit'])
    statuses = result['diagnostics']
    case.check(prefix + 'authenticated', statuses.get('authenticated') is True)
    case.check(prefix + 'cipher-profile', sum(statuses.get(key) is True for key in GPG_AES_STATUSES) == 1)
    restored_file(case, prefix + 'file', path, expected, data, prefix + 'byte-match', prefix + 'private')


def gpg_passphrase(case, inputs, identity, state, fixture):
    require_file_recipe(case.recipe, identity, 'E03')
    if os.geteuid() == 0 or not inputs.tools.get('gpg'):
        case.block('setup', {'capability': 'login-user-gnupg-passphrase', 'available': False})
    binary = installed_candidate(case, state)
    expected, fixture = case.recipe['parameters']['input'], Path(fixture)
    if not fixture.is_file():
        case.block('setup', {'capability': 'pinned-bitcoin-pdf', 'available': False})
    observed = file_observation(fixture)
    case.add_evidence('pinned-input', observed)
    case.check('pinned-input-match', observed.get('regular') is True and observed.get('bytes') == expected['bytes']
               and observed.get('sha256') == expected['sha256'])
    environment = private_environment(case, inputs)
    isolation = GnuPGIsolation(case, inputs, environment)
    environment = isolation.environment
    payload = case.work / 'payload'
    payload.mkdir(mode=0o700)
    source, entered, keyfile = [payload / name for name in ('input.pdf', 'reference-passphrase', 'shared-keyfile')]
    cleanup = {'clean': False}
    case.cleanup = 'unknown'
    proof = None
    try:
        data = fixture.read_bytes()
        if len(data) != expected['bytes'] or hashlib.sha256(data).hexdigest() != expected['sha256']:
            raise ValueError('pinned input changed before private staging')
        atomic_bytes(source, data)
        credentials = [secrets.token_urlsafe(32).encode('ascii') for _ in range(3)]
        if len(set(credentials)) != 3:
            raise ValueError('private case credentials unexpectedly match')
        atomic_bytes(entered, credentials[0] + b'\n')
        # Trailing lines, including NUL, must never become part of the credential.
        atomic_bytes(keyfile, credentials[1] + b'\n' + credentials[2] + b'\n\x00ignored trailing data\n')
        original = {path: sha256_file(path) for path in (source, entered, keyfile)}
        ciphers = {}
        for name, credential, reference_key in (('passphrase', credentials[0], entered), ('keyfile', credentials[1], keyfile)):
            cipher, restored, reference = [payload / (name + suffix) for suffix in ('.gpg', '-restored.pdf', '-reference.pdf')]
            flags = ['--passphrase'] if name == 'passphrase' else ['--passphrase-file', str(keyfile)]
            result = case.private_terminal_operation(name + '-encrypt',
                [binary, 'encrypt', '--method', 'gnupg', *flags, str(source), str(cipher)], case.work, environment, inputs,
                ['New passphrase: ', 'Confirm new passphrase: '] if name == 'passphrase' else [],
                [credential, credential] if name == 'passphrase' else [])
            terminal_check(case, name + '-encrypt-terminal-protocol', result)
            case.check(name + '-encrypt-exit', result['exit'])
            encrypted = file_observation(cipher)
            case.add_evidence(name + '-encrypted-file', encrypted)
            case.check(name + '-cipher-private', encrypted['private'])
            case.check(name + '-cipher-distinct', encrypted.get('bytes', 0) > 0 and encrypted.get('sha256') != expected['sha256'])
            original[cipher] = encrypted['sha256']
            ciphers[name] = cipher
            profile = symmetric_profile(cipher)
            case.add_evidence(name + '-packet-profile', profile)
            case.check(name + '-packet-profile', profile.get('valid') is True and all(
                profile.get(key) == value for key, value in case.recipe['parameters']['gpg_profile'].items())
                and (profile.get('encrypted_data_version') != 2 or profile.get('encrypted_data_cipher') == 9))
            result = case.private_terminal_operation(name + '-decrypt',
                [binary, 'decrypt', '--method', 'gnupg', '--passphrase', str(cipher), str(restored)],
                case.work, environment, inputs, ['Passphrase: '], [credential])
            terminal_check(case, name + '-decrypt-terminal-protocol', result)
            case.check(name + '-decrypt-exit', result['exit'])
            restored_file(case, name + '-restored-file', restored, expected, data,
                          name + '-restored-byte-match', name + '-restored-private')
            argv = [inputs.tools['python'], '-c', PRIVATE_STDIN, str(reference_key), inputs.tools['gpg'],
                    '--no-options', '--no-autostart', '--homedir', str(isolation.home),
                    '--batch', '--no-tty', '--no-symkey-cache', '--pinentry-mode', 'loopback', '--passphrase-fd', '0',
                    '--status-fd', '1', '--output', str(reference), '--decrypt', str(cipher)]
            result = case.private_operation(name + '-reference', argv, case.work, environment, inputs)
            check_gpg_reference(case, name, result, reference, expected, data)
        destination = payload / 'keyfile-restored-with-file.pdf'
        result = case.private_operation('keyfile-decrypt-file',
            [binary, 'decrypt', '--method', 'gnupg', '--passphrase-file', str(keyfile), str(ciphers['keyfile']), str(destination)],
            case.work, environment, inputs)
        terminal_check(case, 'keyfile-decrypt-file-terminal-protocol', result)
        case.check('keyfile-decrypt-file-exit', result['exit'])
        restored_file(case, 'keyfile-restored-with-file', destination, expected, data,
                      'keyfile-decrypt-file-byte-match', 'keyfile-decrypt-file-private')
        proof = isolation.observation()
        case.check('gpg-invocations-confined', proof['valid'] and proof['all_confined'] and proof['all_match']
                   and proof['autostart_disabled'] and proof['invocations'] == case.recipe['parameters']['gpg_invocations'])
        case.check('source-unchanged', all(file_observation(path).get('sha256') == value for path, value in original.items())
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
        case.add_evidence('gpg-isolation', proof if proof is not None else isolation.observation())
    case.check('cleanup-complete', cleanup['clean'])
