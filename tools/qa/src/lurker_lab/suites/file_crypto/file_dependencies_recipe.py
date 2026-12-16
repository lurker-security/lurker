"""E11: two independent missing optional dependencies and embedded age recovery."""

import copy

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.suites.planning.catalog import BITCOIN, assertion, key_for
from .isolation_commands import DEPENDENCY_DIAGNOSTICS


FILE_DEPENDENCY_FACTS = ('runtime-unchanged', 'input-unchanged', 'missing-output-absent', 'cipher-private',
                         'cipher-nonempty-and-distinct', 'restored-private', 'restored-byte-match',
                         'staging-absent', 'private-services-absent')


def file_dependencies_recipe(host, missing):
    if host not in HOST_IDS or missing not in DEPENDENCY_DIAGNOSTICS:
        raise ValueError('unknown native dependency-isolation profile or missing backend')
    retained = 'openssl' if missing == 'gnupg' else 'gnupg'
    mac = host == 'macos'
    profile = {'root_schema': 3, 'io_profile': 'file'}
    if mac:
        profile = {'io_profile': 'macos-sandbox', 'private_diagnostics': {
            'backend-version': {'backend-version': 'gpg (GnuPG)' if retained == 'gnupg' else 'OpenSSL'},
            'missing-backend': {'dependency': DEPENDENCY_DIAGNOSTICS[missing]}}}
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'isolation-prepared',
                                              'missing-backend-absent', 'retained-backend-present', 'copied-cli-match')]
    for name in ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'):
        assertions.append(assertion(name+'-terminal-protocol'))
        assertions.append(assertion(name+'-exit', {'min': 1, 'max': 255}, 'integer-range') if name == 'missing-backend'
                          else assertion(name+'-exit', 0))
        if name in {'backend-version', 'missing-backend'}:
            assertions.append(assertion(name+'-diagnostic'))
        if mac and name == 'missing-backend':
            assertions.append(assertion('missing-output-absent'))
        if mac and name == 'age-encrypt':
            assertions.extend((assertion('cipher-private'), assertion('cipher-nonempty-and-distinct')))
    immediate = {'missing-output-absent', 'cipher-private', 'cipher-nonempty-and-distinct'} if mac else set()
    assertions += [assertion(name) for name in FILE_DEPENDENCY_FACTS if name not in immediate]
    assertions += [assertion('installed-source-unchanged'), assertion('cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E11', backend=missing), 'id': 'E11', 'host': host, 'suite': 'file',
            'operation': 'file-dependencies', 'artifact_kind': 'installed', 'timeout_seconds': 900,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'login-user' if mac else 'mixed',
            'phase': 'exercise', 'cleanup': 'private-files-removed' if mac else 'isolated-file-root-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'missing_backend': missing, 'retained_backend': retained,
                           'negative_tests_permitted': True, **profile,
                           'dependency_diagnostic': DEPENDENCY_DIAGNOSTICS[missing]}, 'assertions': assertions}
