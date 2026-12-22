"""E09: independent backend cases for output preservation and forced publication."""

import copy

from .file_catalog import CMS_FAILURES
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for


SAME_INPUT = 'Input and output refer to the same file.'
EXISTS = 'Output already exists. --force replaces an existing regular file.'
REFUSALS = ('existing', 'same', 'hardlink', 'symlink-input', 'symlink-other', 'dangling', 'directory', 'fifo')


def file_output_recipe(host, backend):
    if host not in HOST_IDS or backend not in {'age', 'gnupg', 'openssl'}:
        raise ValueError('unknown native output case profile or backend')
    assertions = [assertion('installed-artifact-match'), assertion('pinned-input-match')]
    if backend == 'openssl':
        assertions.append(assertion('cms-provider-match'))
    diagnostics = {'encrypt-force': CMS_FAILURES.copy()} if backend == 'openssl' else {}
    for action in ('encrypt', 'decrypt'):
        label = action + '-force'
        assertions += [assertion(label + '-fixture-ready'), assertion(label + '-terminal-protocol'),
                       assertion(label + '-exit', 0), assertion(label + '-distinct-private-inode'),
                       assertion(label + '-original-inode-preserved'), assertion(label + '-bytes-match'),
                       assertion(label + '-source-unchanged'), assertion(label + '-staging-absent')]
    if backend == 'age':
        assertions += [assertion('refusal-key-pair'), assertion('refusal-recipient')]
    refused = {'refusal': True, 'prompt': False, 'signal': False}
    for action in ('encrypt', 'decrypt'):
        for kind in REFUSALS:
            label = action + '-refuse-' + kind
            assertions += [assertion(label + '-fixtures-ready'), assertion(label + '-terminal-protocol'),
                           assertion(label + '-exit', {'min': 1, 'max': 255}, 'integer-range'),
                           assertion(label + '-diagnostic', refused.copy()),
                           assertion(label + '-objects-unchanged'),
                           assertion(label + '-backend-unused'), assertion(label + '-staging-absent')]
            diagnostics[label] = {'refusal': SAME_INPUT if kind in {'same', 'hardlink', 'symlink-input'} else EXISTS,
                                  'prompt': 'Cannot read passphrase from terminal',
                                  'signal': 'Refusal command stopped by signal'}
    for action in ('encrypt', 'decrypt'):
        label = action + '-prompt-order'
        diagnostics[label] = diagnostics[action + '-refuse-existing'].copy()
        assertions += [assertion(label + '-protocol'),
                       assertion(label + '-exit', {'min': 1, 'max': 255}, 'integer-range'),
                       assertion(label + '-objects-unchanged')]
    assertions += [assertion('backend-invocations-bound'), assertion('source-unchanged'),
                   assertion('private-services-absent'),
                   assertion('refuse-before-prompt', {'encrypt': refused.copy(), 'decrypt': refused.copy()}),
                   assertion('cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E09', backend=backend), 'id': 'E09', 'host': host, 'suite': 'file',
            'operation': 'file-output', 'artifact_kind': 'installed', 'timeout_seconds': 600,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user',
            'phase': 'exercise', 'cleanup': 'private-files-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'backend': backend,
                           'refusals': list(REFUSALS), 'refusal_timeout_seconds': 15,
                           'gpg_invocations': 2,
                           'openssl_queries': {'version': 2, 'modules-directory': 2,
                                               'certificate-decrypt': 0, 'private-key-decrypt': 0, 'other': 0},
                           'private_diagnostics': diagnostics}, 'assertions': assertions}
