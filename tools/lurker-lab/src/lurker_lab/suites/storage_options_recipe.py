"""Freeze the installed V08 storage option refusals."""

from .catalog import LINUX, assertion, key_for
from .qualification_scope import refusal_scope_keys
from .storage_commands import default_storage_profile
from .storage_recipe import storage_command_assertions


OPERATION = 'storage-option-refusal'
HOSTS = LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd', 'macos'}
READ_ONLY = 'Option --readonly was removed. Mount access follows filesystem and driver capabilities.'
DIRECTORY_FILESYSTEM = 'Filesystem selection requires a supported encrypted file container or native device route.'


def macos_storage_refusal_recipe(key):
    if key not in refusal_scope_keys('macos') or '/V08/' in key:
        raise ValueError('Shared Mac storage refusal requires a planned V04 through V07 case')
    _, identifier, backend, filesystem, role, _, privilege, *_ = key.split('/')
    if identifier == 'V07':
        checks = [assertion('installed-artifact-match'), assertion('native-inventory-readable')]
        directory = role == 'backing'
        if directory:
            checks.append(assertion('plain-apfs-image-admitted'))
        checks.extend((assertion('fixture-ready'), assertion('refuse-terminal-protocol'), assertion('refuse-exit', 1),
                       assertion('refuse-diagnostic'), assertion('destination-unchanged'), assertion('no-active-create-session')))
        if directory:
            checks.append(assertion('apfs-backing-retired'))
        checks.extend((assertion('installed-source-unchanged'), assertion('native-negative-procedure-completed'),
                       assertion('cleanup-complete')))
        diagnostic = ('Vault target must not already exist.' if directory else
                      'Target file already exists. Re-run with --force to overwrite it.')
        parameters = {'backend': backend, 'filesystem': filesystem, 'negative_tests_permitted': True,
                      'volume_encrypted': backend == 'apfs', 'size_gb': '0.5', 'force': False,
                      'private_diagnostics': {'refuse': {'existing-destination': diagnostic}}}
        return {'schema': 1, 'key': key, 'id': identifier, 'host': 'macos', 'suite': 'storage',
                'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 900,
                'requires': [key_for('macos', 'B05')], 'fixture': 'private-files', 'privilege': privilege,
                'phase': 'exercise', 'cleanup': 'release-owned-storage', 'parameters': parameters, 'assertions': checks}
    return {'schema': 1, 'key': key, 'id': identifier, 'host': 'macos', 'suite': 'storage',
            'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 60, 'requires': [],
            'fixture': 'encrypted-directory' if role == 'backing' else 'encrypted-file', 'privilege': privilege,
            'phase': 'exercise', 'cleanup': 'policy-no-change',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'negative_tests_permitted': False},
            'assertions': [assertion('native-negative-procedure-completed')]}


def storage_options_recipe(host):
    if host not in HOSTS:
        raise ValueError('V08 requires a supported native file fixture')
    profile = default_storage_profile(host)
    profile['happy_only'] = False
    privilege = 'login-user' if host == 'macos' else 'mixed'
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
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')],
            'fixture': 'encrypted-file', 'privilege': privilege, 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'profile': profile, 'frontend': 'cli', 'filesystem_option': None,
                           'negative_tests_permitted': True,
                           'directory_backend': 'cryfs' if host in {'netbsd', 'openbsd'} else 'gocryptfs',
                           'private_diagnostics': {'readonly': {'removed-option': READ_ONLY},
                                                   'directory-filesystem': {'invalid-selection': DIRECTORY_FILESYSTEM}}},
            'assertions': assertions}
