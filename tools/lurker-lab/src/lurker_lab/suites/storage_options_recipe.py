"""Freeze the installed V08 storage option refusals."""

from .catalog import LINUX, assertion, key_for
from .storage_commands import default_storage_profile
from .storage_recipe import storage_command_assertions


OPERATION = 'storage-option-refusal'
HOSTS = LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd', 'macos'}
READ_ONLY = 'Option --readonly was removed. Mount access follows filesystem and driver capabilities.'
DIRECTORY_FILESYSTEM = 'Filesystem selection requires a supported encrypted file container or native device route.'


def storage_options_recipe(host):
    if host not in HOSTS:
        raise ValueError('V08 requires a supported native file fixture')
    profile = default_storage_profile(host)
    mac_policy = host == 'macos'
    privilege = 'login-user' if mac_policy else 'mixed'
    assertions = [assertion('installed-artifact-match'), assertion('storage-inventory-readable'),
                  assertion('options-file-fixture-ready'), *storage_command_assertions('cli', 'create'),
                  assertion('options-original-file-closed'), assertion('options-directory-fixture-ready')]
    for label in ('readonly', 'directory-filesystem'):
        assertions.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 1),
                           assertion(label + '-diagnostic'), assertion(label + '-native-state-preserved'),
                           assertion(label + '-owned-fixtures-preserved')))
    assertions.extend(assertion(name) for name in ('installed-source-unchanged', 'native-inventory-restored', 'cleanup-complete'))
    return {'schema': 1, 'key': f"{host}/V08/{profile['backend']}/{profile['filesystem']}/inner/file/{privilege}/cli/passphrase/aes/default",
            'id': 'V08', 'host': host, 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [] if mac_policy else [key_for(host, 'B05')],
            'fixture': 'encrypted-file', 'privilege': privilege, 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'profile': profile, 'frontend': 'cli', 'filesystem_option': None,
                           'negative_tests_permitted': not mac_policy,
                           'directory_backend': 'cryfs' if host in {'netbsd', 'openbsd'} else 'gocryptfs',
                           'private_diagnostics': {'readonly': {'removed-option': READ_ONLY},
                                                   'directory-filesystem': {'invalid-selection': DIRECTORY_FILESYSTEM}}},
            'assertions': assertions}
