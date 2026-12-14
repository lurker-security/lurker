"""File qualification recipes. These do not enlarge the fixed development pilot."""

import copy

from lurker_lab.common.inventory import HOST_IDS
from .catalog import BITCOIN, assertion, key_for
from .helper_recipe import helper_system
from .cms_metadata import AES256_CBC, AES256_GCM, AES256_WRAP, AUTH_ENVELOPE, DATA, HKDF_SHA256, HMAC_SHA1, ML_KEM_768, ML_KEM_1024, PBKDF2, PWRI_KEK


CLASSICAL_DIAGNOSTIC = "Expected a post-quantum age recipient (age1pq1 or age1tagpq1)"
GPG_PROFILE = {'cipher': 9, 's2k_type': 3, 'hash': 10, 'count': 65011712}
GPG_WRONG_PASSPHRASE = 'GnuPG could not decrypt the file with the supplied passphrase.'
CMS_KEY_LENGTH_DIAGNOSTIC = 'A CMS AES keyfile must contain 32 raw bytes or 64 hex digits.'
CMS_WRONG_PASSPHRASE = {'unlock': 'Unlock CMS file with passphrase failed', 'authentication': 'Decrypt CMS file failed'}
CMS_CERTIFICATE_LABELS = ('fixture-ca', 'fixture-alice-key', 'fixture-alice-public', 'fixture-alice-certificate',
                          'fixture-bob-key', 'fixture-bob-public', 'fixture-bob-certificate')
GPG_AES_STATUSES = {name: {'line': '[GNUPG:] DECRYPTION_INFO ' + fields} for name, fields in (
    ('mdc', '2 9 0'), ('mdc-legacy', '2 9'), ('eax', '0 9 1'), ('ocb', '0 9 2'), ('gcm', '0 9 3'),
    ('mdc-compliance', '2 9 0 0'), ('eax-compliance', '0 9 1 0'), ('ocb-compliance', '0 9 2 0'), ('gcm-compliance', '0 9 3 0'))}


def require_file_recipe(recipe, identity, identifier, *, backend=None):
    """Reject a different host or a reduced historical variant before any operation."""
    if (recipe["host"] != identity.host_id or identity.system != helper_system(identity.host_id)
            or recipe["key"] != key_for(identity.host_id, identifier, backend=backend)):
        raise ValueError("file operation requires its assigned native recipe")


def age_recipient_recipe(host):
    if host not in HOST_IDS:
        raise ValueError("unknown native file case profile")
    assertions = [assertion("installed-artifact-match"), assertion("pinned-input-match"),
                  assertion("recipient-fixtures-ready"), assertion("identities-private"), assertion("recipients-distinct"),
                  assertion("encrypt-terminal-protocol"), assertion("encrypt-exit", 0), assertion("cipher-private"),
                  assertion("ciphertext-nonempty-and-distinct"), assertion("hybrid-recipient-profile")]
    for name in ("alice", "bob"):
        assertions += [assertion(name + "-decrypt-terminal-protocol"), assertion(name + "-decrypt-exit", 0),
                       assertion(name + "-restored-byte-match"), assertion(name + "-restored-private"),
                       assertion(name + "-reference-terminal-protocol"), assertion(name + "-reference-exit", 0),
                       assertion(name + "-reference-byte-match"), assertion(name + "-reference-private")]
    parameters = {"input": copy.deepcopy(BITCOIN),
                  "private_diagnostics": {"classical-encrypt": {"pq-required": CLASSICAL_DIAGNOSTIC}}}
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


def cms_shared_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    happy_only = host == 'macos'
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'cms-provider-match', 'credentials-private')]
    for run, credentials in (('passphrase', ('passphrase',)), ('raw-key', ('raw', 'hex')), ('hex-key', ('raw', 'hex'))):
        assertions += [assertion(run + '-encrypt-terminal-protocol'), assertion(run + '-encrypt-exit', 0),
                       assertion(run + '-cipher-private'), assertion(run + '-cipher-distinct'), assertion(run + '-cms-profile')]
        for credential in credentials:
            prefix = run + '-' + credential
            assertions += [assertion(prefix + '-decrypt-terminal-protocol'), assertion(prefix + '-decrypt-exit', 0),
                           assertion(prefix + '-restored-byte-match'), assertion(prefix + '-restored-private')]
        assertions += [assertion(run + '-reference-terminal-protocol'), assertion(run + '-reference-exit', 0),
                       assertion(run + '-reference-proof'), assertion(run + '-reference-byte-match'), assertion(run + '-reference-private')]
    diagnostics = {}
    if not happy_only:
        assertions += [assertion('invalid-key-terminal-protocol'), assertion('invalid-key-exit', {'min': 1, 'max': 255}, 'integer-range'),
                       assertion('invalid-key-diagnostic'), assertion('invalid-key-output-absent'), assertion('private-staging-absent')]
        diagnostics['invalid-key'] = {'key-length': CMS_KEY_LENGTH_DIAGNOSTIC}
    assertions += [assertion(name) for name in ('cms-invocations-bound', 'source-unchanged', 'cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E06'), 'id': 'E06', 'host': host, 'suite': 'file',
            'operation': 'cms-shared', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'happy_only': happy_only,
                           'content_profile': {'content_type': AUTH_ENVELOPE, 'encrypted_content_type': DATA,
                                               'cipher': AES256_GCM, 'nonce_bytes': 12, 'tag_bytes': 16},
                           'password_profile': {'kind': 'password', 'kdf': PBKDF2, 'iterations': 1400000,
                                                'prf': HMAC_SHA1, 'wrap_algorithm': PWRI_KEK, 'wrap_cipher': AES256_CBC, 'wrap_iv_bytes': 16},
                           'key_profile': {'kind': 'key', 'wrap_algorithm': AES256_WRAP, 'wrapped_key_bytes': 40},
                           'openssl_queries': {'version': 8 if happy_only else 9, 'modules-directory': 8 if happy_only else 9,
                                               'certificate-decrypt': 0, 'other': 0},
                           'private_diagnostics': diagnostics}, 'assertions': assertions}


def cms_recipient_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'cms-provider-match')]
    for label in CMS_CERTIFICATE_LABELS:
        assertions += [assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0)]
    assertions += [assertion(name) for name in ('credentials-private', 'recipient-credentials-distinct', 'encrypt-terminal-protocol')]
    assertions += [assertion('encrypt-exit', 0), assertion('cipher-private'), assertion('cipher-distinct'), assertion('cms-recipient-profile')]
    for person in ('alice', 'bob'):
        assertions += [assertion(person + '-decrypt-terminal-protocol'), assertion(person + '-decrypt-exit', 0),
                       assertion(person + '-restored-byte-match'), assertion(person + '-restored-private'),
                       assertion(person + '-reference-terminal-protocol'), assertion(person + '-reference-exit', 0),
                       assertion(person + '-reference-proof'),
                       assertion(person + '-reference-byte-match'), assertion(person + '-reference-private')]
    assertions += [assertion(name) for name in ('cms-invocations-bound', 'reference-tools-bound', 'source-unchanged', 'cleanup-complete')]
    kem_profiles = []
    for kem, length in ((ML_KEM_768, 1088), (ML_KEM_1024, 1568)):
        kem_profiles.append({'kind': 'kem', 'identifier_kind': 'issuer-and-serial', 'kem_algorithm': kem, 'kem_parameters': 'absent',
                             'encapsulation_bytes': length, 'kdf': HKDF_SHA256, 'kdf_parameters': 'absent', 'kek_bytes': 32,
                             'ukm_bytes': None, 'wrap_algorithm': AES256_WRAP, 'wrap_parameters': 'absent', 'wrapped_key_bytes': 40})
    return {'schema': 1, 'key': key_for(host, 'E07'), 'id': 'E07', 'host': host, 'suite': 'file',
            'operation': 'cms-recipients', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'happy_only': host == 'macos',
                           'content_profile': {'content_type': AUTH_ENVELOPE, 'encrypted_content_type': DATA,
                                               'cipher': AES256_GCM, 'nonce_bytes': 12, 'tag_bytes': 16},
                           'kem_profiles': kem_profiles,
                           'openssl_queries': {'version': 3, 'modules-directory': 1, 'certificate-decrypt': 2, 'other': 0},
                           'private_diagnostics': {}}, 'assertions': assertions}


def cms_mixed_recipe(host):
    if host not in HOST_IDS:
        raise ValueError('unknown native file case profile')
    happy_only = host == 'macos'
    recipient = cms_recipient_recipe(host)
    parameters = copy.deepcopy(recipient['parameters'])
    shared = cms_shared_recipe(host)['parameters']
    parameters.update(password_profile=shared['password_profile'], key_profile=shared['key_profile'],
                      openssl_queries={'version': 5 if happy_only else 6, 'modules-directory': 3 if happy_only else 4,
                                       'certificate-decrypt': 2, 'other': 0})
    assertions = copy.deepcopy(recipient['assertions'][:3 + 2 * len(CMS_CERTIFICATE_LABELS) + 2])
    assertions += [assertion('shared-credentials-private'), assertion('encrypt-terminal-protocol'), assertion('encrypt-exit', 0),
                   assertion('cipher-private'), assertion('cipher-distinct'), assertion('cms-mixed-profile')]
    for name in ('alice', 'bob', 'key', 'passphrase'):
        assertions += [assertion(name + '-decrypt-terminal-protocol'), assertion(name + '-decrypt-exit', 0),
                       assertion(name + '-restored-byte-match'), assertion(name + '-restored-private'),
                       assertion(name + '-reference-terminal-protocol'), assertion(name + '-reference-exit', 0),
                       assertion(name + '-reference-proof'), assertion(name + '-reference-byte-match'), assertion(name + '-reference-private')]
    if not happy_only:
        assertions += [assertion('wrong-decrypt-terminal-protocol'), assertion('wrong-decrypt-exit', {'min': 1, 'max': 255}, 'integer-range'),
                       assertion('wrong-passphrase-diagnostic'), assertion('wrong-output-absent'), assertion('private-staging-absent')]
        parameters['private_diagnostics']['wrong-decrypt'] = copy.deepcopy(CMS_WRONG_PASSPHRASE)
    assertions += [assertion(name) for name in ('cms-invocations-bound', 'reference-tools-bound', 'source-unchanged', 'cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E08'), 'id': 'E08', 'host': host, 'suite': 'file',
            'operation': 'cms-mixed', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed', 'parameters': parameters, 'assertions': assertions}
