"""E11: two independent missing optional dependencies and embedded age recovery."""

import copy

from lurker_lab.common.inventory import HOST_IDS
from .catalog import BITCOIN, assertion, key_for
from .isolation_commands import DEPENDENCY_DIAGNOSTICS


FILE_DEPENDENCY_FACTS = ('runtime-unchanged', 'input-unchanged', 'missing-output-absent', 'cipher-private',
                         'cipher-nonempty-and-distinct', 'restored-private', 'restored-byte-match',
                         'staging-absent', 'private-services-absent')


def file_dependencies_recipe(host, missing):
    if host not in HOST_IDS or missing not in DEPENDENCY_DIAGNOSTICS:
        raise ValueError('unknown native dependency-isolation profile or missing backend')
    retained = 'openssl' if missing == 'gnupg' else 'gnupg'
    assertions = [assertion(name) for name in ('installed-artifact-match', 'pinned-input-match', 'isolation-prepared',
                                              'missing-backend-absent', 'retained-backend-present', 'copied-cli-match')]
    for name in ('backend-version', 'missing-backend', 'age-encrypt', 'age-decrypt'):
        assertions.append(assertion(name+'-terminal-protocol'))
        assertions.append(assertion(name+'-exit', {'min': 1, 'max': 255}, 'integer-range') if name == 'missing-backend'
                          else assertion(name+'-exit', 0))
        if name in {'backend-version', 'missing-backend'}:
            assertions.append(assertion(name+'-diagnostic'))
    assertions += [assertion(name) for name in FILE_DEPENDENCY_FACTS]
    assertions += [assertion('installed-source-unchanged'), assertion('cleanup-complete')]
    return {'schema': 1, 'key': key_for(host, 'E11', backend=missing), 'id': 'E11', 'host': host, 'suite': 'file',
            'operation': 'file-dependencies', 'artifact_kind': 'installed', 'timeout_seconds': 900,
            'requires': [key_for(host, 'B05')], 'fixture': 'bitcoin-pdf', 'privilege': 'mixed',
            'phase': 'exercise', 'cleanup': 'isolated-file-root-removed',
            'parameters': {'input': copy.deepcopy(BITCOIN), 'missing_backend': missing, 'retained_backend': retained,
                           'negative_tests_permitted': host != 'macos', 'io_profile': 'file', 'root_schema': 3,
                           'dependency_diagnostic': DEPENDENCY_DIAGNOSTICS[missing]}, 'assertions': assertions}
