"""File qualification recipes. These do not enlarge the fixed development pilot."""

import copy

from lurker_lab.common.inventory import HOST_IDS
from .catalog import BITCOIN, assertion, key_for


CLASSICAL_DIAGNOSTIC = "Expected a post-quantum age recipient (age1pq1 or age1tagpq1)"
GPG_PROFILE = {'cipher': 9, 's2k_type': 3, 'hash': 10, 'count': 65011712}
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
