"""File qualification recipes. These do not enlarge the fixed development pilot."""

import copy

from lurker_lab.common.inventory import HOST_IDS
from .catalog import BITCOIN, assertion, key_for


CLASSICAL_DIAGNOSTIC = "Expected a post-quantum age recipient (age1pq1 or age1tagpq1)"
GPG_PROFILE = {'cipher': 9, 's2k_type': 3, 'hash': 10, 'count': 65011712}
GPG_WRONG_PASSPHRASE = 'GnuPG could not decrypt the file with the supplied passphrase.'
GPG_AES_STATUSES = {name: {'line': '[GNUPG:] DECRYPTION_INFO ' + fields} for name, fields in (
    ('mdc', '2 9 0'), ('mdc-legacy', '2 9'), ('eax', '0 9 1'), ('ocb', '0 9 2'), ('gcm', '0 9 3'),
    ('mdc-compliance', '2 9 0 0'), ('eax-compliance', '0 9 1 0'), ('ocb-compliance', '0 9 2 0'), ('gcm-compliance', '0 9 3 0'))}


def age_recipient_recipe(host):
    if host not in HOST_IDS:
        raise ValueError("unknown native file case profile")
    happy_only = host == "macos"
    assertions = [assertion("installed-artifact-match"), assertion("pinned-input-match"),
                  assertion("recipient-fixtures-ready"), assertion("identities-private"), assertion("recipients-distinct"),
                  assertion("encrypt-terminal-protocol"), assertion("encrypt-exit", 0), assertion("cipher-private"),
                  assertion("ciphertext-nonempty-and-distinct"), assertion("hybrid-recipient-profile")]
    for name in ("alice", "bob"):
        assertions += [assertion(name + "-decrypt-terminal-protocol"), assertion(name + "-decrypt-exit", 0),
                       assertion(name + "-restored-byte-match"), assertion(name + "-restored-private"),
                       assertion(name + "-reference-terminal-protocol"), assertion(name + "-reference-exit", 0),
                       assertion(name + "-reference-byte-match"), assertion(name + "-reference-private")]
    parameters = {"input": copy.deepcopy(BITCOIN), "happy_only": happy_only, "private_diagnostics": {}}
    if not happy_only:
        parameters["private_diagnostics"] = {"classical-encrypt": {"pq-required": CLASSICAL_DIAGNOSTIC}}
        assertions += [assertion("classical-fixture-ready"), assertion("classical-encrypt-terminal-protocol"),
                       assertion("classical-encrypt-exit", {"min": 1, "max": 255}, "integer-range"),
                       assertion("classical-diagnostic"), assertion("classical-output-absent"), assertion("private-staging-absent")]
    assertions += [assertion("source-unchanged"), assertion("cleanup-complete")]
    return {"schema": 1, "key": key_for(host, "E02"), "id": "E02", "host": host, "suite": "file",
            "operation": "age-recipients", "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "bitcoin-pdf", "privilege": "login-user",
            "phase": "exercise", "cleanup": "private-files-removed", "parameters": parameters, "assertions": assertions}


def gpg_passphrase_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    assertions = [assertion('installed-artifact-match'), assertion('pinned-input-match')]
    for name in ('passphrase', 'keyfile'):
        assertions += [assertion(name + '-encrypt-terminal-protocol'), assertion(name + '-encrypt-exit', 0),
                       assertion(name + '-cipher-private'), assertion(name + '-cipher-distinct'), assertion(name + '-packet-profile'),
                       assertion(name + '-decrypt-terminal-protocol'), assertion(name + '-decrypt-exit', 0),
                       assertion(name + '-restored-byte-match'), assertion(name + '-restored-private'),
                       assertion(name + '-reference-terminal-protocol'), assertion(name + '-reference-exit', 0),
                       assertion(name + '-reference-byte-match'), assertion(name + '-reference-private'), assertion(name + '-reference-cipher-profile')]
    assertions += [assertion('keyfile-decrypt-file-terminal-protocol'), assertion('keyfile-decrypt-file-exit', 0),
                   assertion('keyfile-decrypt-file-byte-match'), assertion('keyfile-decrypt-file-private'),
                   assertion('gpg-invocations-confined'), assertion('source-unchanged'), assertion('private-services-absent'), assertion('cleanup-complete')]
    parameters = {'input': copy.deepcopy(BITCOIN), 'happy_only': host == 'macos', 'gpg_profile': copy.deepcopy(GPG_PROFILE),
                  'gpg_invocations': 5, 'private_diagnostics': {
                      name + '-reference': copy.deepcopy(GPG_AES_STATUSES) for name in ('passphrase', 'keyfile')}}
    return {'schema': 1, 'key': key_for(host, 'E03'), 'id': 'E03', 'host': host, 'suite': 'file',
            'operation': 'gpg-passphrase', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed', 'parameters': parameters, 'assertions': assertions}


def gpg_recipient_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'recipient-fixtures-ready',
                  'recipient-keyrings-distinct', 'recipient-keys-private', 'keys-list-terminal-protocol')]
    assertions += [assertion('keys-list-exit', 0), assertion('listed-primary-fingerprint')]
    diagnostics = {}
    for run, recipients in (('fingerprint', ('alice',)), ('public-files', ('alice', 'bob'))):
        assertions += [assertion(run + '-encrypt-terminal-protocol'), assertion(run + '-encrypt-exit', 0),
                       assertion(run + '-cipher-private'), assertion(run + '-cipher-distinct'), assertion(run + '-recipient-profile')]
        for person in recipients:
            prefix = run + '-' + person
            assertions += [assertion(prefix + '-decrypt-terminal-protocol'), assertion(prefix + '-decrypt-exit', 0),
                           assertion(prefix + '-restored-byte-match'), assertion(prefix + '-restored-private'),
                           assertion(prefix + '-reference-terminal-protocol'), assertion(prefix + '-reference-exit', 0),
                           assertion(prefix + '-reference-byte-match'), assertion(prefix + '-reference-private'),
                           assertion(prefix + '-reference-cipher-profile')]
            diagnostics[prefix + '-reference'] = copy.deepcopy(GPG_AES_STATUSES)
    assertions += [assertion(name) for name in ('gpg-invocations-confined', 'source-unchanged', 'agents-closed', 'cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E04'), 'id': 'E04', 'host': host, 'suite': 'file',
            'operation': 'gpg-recipients', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'happy_only': host == 'macos',
                           'gpg_invocations': {'alice': 4, 'bob': 1, 'empty': 1}, 'private_diagnostics': diagnostics},
            'assertions': assertions}


def gpg_mixed_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    happy_only = host == 'macos'
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'recipient-fixtures-ready',
                  'recipient-keyrings-distinct', 'recipient-keys-private', 'keyfile-private', 'mixed-encrypt-terminal-protocol')]
    assertions += [assertion('mixed-encrypt-exit', 0), assertion('mixed-cipher-private'), assertion('mixed-cipher-distinct'),
                   assertion('mixed-recipient-profile')]
    diagnostics = {}
    for person in ('alice', 'bob'):
        prefix = 'mixed-' + person
        assertions += [assertion(prefix + '-decrypt-terminal-protocol'), assertion(prefix + '-decrypt-exit', 0),
                       assertion(prefix + '-restored-byte-match'), assertion(prefix + '-restored-private'),
                       assertion(prefix + '-reference-terminal-protocol'), assertion(prefix + '-reference-exit', 0),
                       assertion(prefix + '-reference-byte-match'), assertion(prefix + '-reference-private'),
                       assertion(prefix + '-reference-cipher-profile')]
        diagnostics[prefix + '-reference'] = copy.deepcopy(GPG_AES_STATUSES)
    for name in ('shared-file', 'shared-passphrase'):
        assertions += [assertion(name + '-decrypt-terminal-protocol'), assertion(name + '-decrypt-exit', 0),
                       assertion(name + '-restored-byte-match'), assertion(name + '-restored-private')]
    assertions += [assertion('shared-reference-terminal-protocol'), assertion('shared-reference-exit', 0),
                   assertion('shared-reference-byte-match'), assertion('shared-reference-private'), assertion('shared-reference-cipher-profile')]
    diagnostics['shared-reference'] = copy.deepcopy(GPG_AES_STATUSES)
    if not happy_only:
        assertions += [assertion('wrong-decrypt-terminal-protocol'), assertion('wrong-decrypt-exit', {'min': 1, 'max': 255}, 'integer-range'),
                       assertion('wrong-passphrase-diagnostic'), assertion('wrong-output-absent'), assertion('private-staging-absent')]
        diagnostics['wrong-decrypt'] = {'wrong-passphrase': GPG_WRONG_PASSPHRASE}
    assertions += [assertion(name) for name in ('gpg-invocations-confined', 'source-unchanged', 'agents-closed', 'cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E05'), 'id': 'E05', 'host': host, 'suite': 'file',
            'operation': 'gpg-mixed', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'happy_only': happy_only, 'gpg_profile': copy.deepcopy(GPG_PROFILE),
                           'gpg_agent_exit_codes': [0, 2],
                           'gpg_invocations': {'alice': 1, 'bob': 1, 'empty': 3 if happy_only else 4},
                           'private_diagnostics': diagnostics}, 'assertions': assertions}
