"""E10: independently admitted backend cases for three truncated ciphertexts."""

import copy

from .file_catalog import CMS_FAILURES
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for


TRUNCATIONS = ('prefix-eight', 'half', 'last-byte')
DIAGNOSTICS = {
    'age': {'read': 'Reading age file:', 'unlock': 'Decrypting age file:', 'payload': 'Writing decrypted age file'},
    'gnupg': {'credential': 'GnuPG could not decrypt the file with the supplied passphrase.',
              'operation': 'GnuPG file operation failed'},
    'openssl': {'read': 'Read binary CMS envelope failed', 'unlock': 'Unlock CMS file with passphrase failed',
                'authentication': 'Decrypt CMS file failed'},
}


def file_truncated_recipe(host, backend):
    if host not in HOST_IDS or backend not in DIAGNOSTICS:
        raise ValueError('unknown native truncated case profile or backend')
    assertions = [assertion('installed-artifact-match'), assertion('pinned-input-match')]
    if backend == 'openssl':
        assertions.append(assertion('cms-provider-match'))
    assertions += [assertion('encrypt-terminal-protocol'), assertion('encrypt-exit', 0), assertion('cipher-private'),
                   assertion('cipher-nonempty-and-distinct'), assertion('baseline-decrypt-terminal-protocol'),
                   assertion('baseline-decrypt-exit', 0), assertion('baseline-restored-byte-match'),
                   assertion('baseline-restored-private'), assertion('baseline-inputs-unchanged')]
    for name in TRUNCATIONS:
        assertions += [assertion(name + '-fixture-ready'), assertion(name + '-decrypt-terminal-protocol'),
                       assertion(name + '-decrypt-exit', {'min': 1, 'max': 255}, 'integer-range'),
                       assertion(name + '-diagnostic'), assertion(name + '-destination-absent'),
                       assertion(name + '-staging-absent'), assertion(name + '-inputs-unchanged')]
    assertions += [assertion('backend-invocations-bound'), assertion('source-unchanged'),
                   assertion('private-services-absent'), assertion('cleanup-complete')]
    diagnostics = {name + '-decrypt': copy.deepcopy(DIAGNOSTICS[backend]) for name in TRUNCATIONS}
    if backend == 'openssl':
        diagnostics['encrypt'] = CMS_FAILURES.copy()
    return {'schema': 1, 'key': key_for(host, 'E10', backend=backend), 'id': 'E10', 'host': host, 'suite': 'file',
            'operation': 'file-truncated', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'backend': backend,
                           'negative_tests_permitted': True, 'truncations': list(TRUNCATIONS),
                           'gpg_invocations': 5,
                           'openssl_queries': {'version': 5, 'modules-directory': 5,
                                               'certificate-decrypt': 0, 'private-key-decrypt': 0, 'other': 0},
                           'private_diagnostics': diagnostics},
            'assertions': assertions}
