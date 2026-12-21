"""Freeze installed V08 option refusals and the Mac storage refusal procedures."""

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.directories.directory_busy import DIAGNOSTIC as DIRECTORY_BUSY
from lurker_lab.suites.directories.directory_duplicate import FOLDER_DIAGNOSTIC, PATHS
from lurker_lab.suites.planning.qualification_scope import refusal_scope_keys
from .storage_commands import default_storage_profile
from .storage_recipe import storage_command_assertions


OPERATION = 'storage-option-refusal'
HOSTS = LINUX | {'freebsd', 'netbsd', 'openbsd', 'dragonflybsd', 'macos'}
READ_ONLY = 'Option --readonly was removed. Mount access follows filesystem and driver capabilities.'
DIRECTORY_FILESYSTEM = '--filesystem does not apply to this operation.'


BUSY = {'resource-busy': 'Resource busy', 'device-busy': 'Device busy', 'volume-busy': 'is busy',
        'dissented': 'dissented by PID', 'could-not-unmount': 'could not be unmounted',
        'failed-unmount': 'failed to unmount', 'unable-to-unmount': 'Unable to unmount'}
WRONG = {
    'apple': {'authentication': 'Authentication error', 'password': 'incorrect password'},
    'apfs': {'passphrase': 'Passphrase incorrect', 'password': 'password is incorrect',
             'incorrect': 'incorrect passphrase'},
    'veracrypt': {'password': 'Incorrect password', 'password-or-format': 'Incorrect password or not a VeraCrypt volume'},
    'gocryptfs': {'startup': 'gocryptfs mount failed (', 'password': 'Password incorrect'},
    'cryfs': {'startup': 'cryfs mount failed (', 'password': 'Wrong password'},
    'cryptomator': {'startup': 'Cryptomator startup failed', 'password': 'Invalid passphrase'},
}


def mac_vault_checks(identifier, backend, directory):
    checks = [assertion('create-terminal-protocol'), assertion('create-exit', 0)]
    if directory:
        checks.append(assertion('ciphertext-directory-owned'))
    elif backend == 'veracrypt':
        checks.append(assertion('private-vault-created'))
    else:
        checks.extend((assertion('private-image-created'), assertion('create-left-image-detached'),
                       assertion('image-level-encryption', backend == 'apple')))
        if backend == 'apfs':
            checks.append(assertion('new-apfs-volume-locked'))
    checks.append(assertion('create-left-no-attachment'))
    for phase in ('open', 'reopen'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified'), assertion(phase + '-payload-match')))
        if phase == 'open' and identifier == 'V05':
            checks.append(assertion('duplicate-fixture-ready'))
            for label in PATHS:
                if label == 'alias-source':
                    checks.append(assertion('duplicate-alias-matches'))
                checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 1),
                               assertion(label + '-diagnostic'), assertion(label + '-and-mount-unchanged'),
                               assertion(label + '-payload-unchanged')))
            checks.append(assertion('duplicate-leaves-retired'))
        elif phase == 'open' and identifier == 'V06':
            checks.extend((assertion('busy-consumer-admitted'), assertion('busy-terminal-protocol'),
                           assertion('busy-exit', 1), assertion('busy-diagnostic'),
                           assertion('busy-source-and-mount-unchanged'), assertion('busy-payload-unchanged'),
                           assertion('busy-consumer-released')))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-released')))
        if phase == 'open' and identifier == 'V04':
            checks.extend((assertion('wrong-terminal-protocol'), assertion('wrong-exit', 1),
                           assertion('wrong-diagnostic'), assertion('wrong-native-resources-absent'),
                           assertion('wrong-source-unchanged')))
    return checks


def macos_storage_refusal_recipe(key):
    if key not in refusal_scope_keys('macos') or '/V08/' in key:
        raise ValueError('Shared Mac storage refusal requires a planned V04 through V07 case')
    _, identifier, backend, filesystem, role, _, privilege, *_ = key.split('/')
    checks = [assertion('installed-artifact-match'), assertion('native-inventory-readable')]
    directory = role == 'backing'
    if directory:
        checks.append(assertion('plain-apfs-image-admitted'))
    if identifier == 'V07':
        checks.extend((assertion('fixture-ready'), assertion('refuse-terminal-protocol'), assertion('refuse-exit', 1),
                       assertion('refuse-diagnostic'), assertion('destination-unchanged'), assertion('no-active-create-session')))
        diagnostic = ('Vault target must not already exist.' if directory else
                      'File exists. Use --force only for an intentional replacement.')
        diagnostics = {'refuse': {'existing-destination': diagnostic}}
    else:
        checks.extend(mac_vault_checks(identifier, backend, directory))
        if identifier == 'V04':
            diagnostics = {'wrong': WRONG[backend]}
        elif identifier == 'V06':
            diagnostics = {'busy': {'busy-close-refused': DIRECTORY_BUSY} if directory else BUSY}
        else:
            duplicate = (FOLDER_DIAGNOSTIC if directory else
                         'Disk image is already attached. Close it before opening again.' if backend == 'apfs' else
                         'Container or mount point is already in use.')
            diagnostics = {label: {'duplicate-vault': duplicate} for label in PATHS}
            if not directory:
                from .storage_duplicate_recipe import TRACKED_SESSION
                diagnostics['same-source']['tracked-session'] = TRACKED_SESSION
    if directory:
        checks.append(assertion('apfs-backing-retired'))
    checks.extend((assertion('installed-source-unchanged'), assertion('native-negative-procedure-completed'),
                   assertion('cleanup-complete')))
    parameters = {'backend': backend, 'filesystem': filesystem, 'negative_tests_permitted': True,
                  'volume_encrypted': backend == 'apfs', 'size_gb': '0.5', 'force': False,
                  'private_diagnostics': diagnostics}
    return {'schema': 1, 'key': key, 'id': identifier, 'host': 'macos', 'suite': 'storage',
            'operation': OPERATION, 'artifact_kind': 'installed', 'timeout_seconds': 900,
            'requires': [key_for('macos', 'B05')], 'fixture': 'private-files', 'privilege': privilege,
            'phase': 'exercise', 'cleanup': 'release-owned-storage', 'parameters': parameters, 'assertions': checks}


def storage_options_recipe(host):
    if host not in HOSTS:
        raise ValueError('V08 requires a supported native file fixture')
    profile = default_storage_profile(host)
    privilege = 'login-user' if host == 'macos' else 'mixed'
    assertions = [assertion('installed-artifact-match'), assertion('storage-inventory-readable'),
                  assertion('options-file-fixture-ready'), *storage_command_assertions('cli', 'create'),
                  assertion('options-original-file-closed')]
    diagnostics = {'readonly': {'removed-option': READ_ONLY}}
    directory = None
    if host != 'dragonflybsd':
        directory = 'cryfs' if host in {'netbsd', 'openbsd'} else 'gocryptfs'
        assertions.append(assertion('options-directory-fixture-ready'))
        diagnostics['directory-filesystem'] = {'invalid-selection': DIRECTORY_FILESYSTEM}
    for label in diagnostics:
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
                           'directory_backend': directory, 'private_diagnostics': diagnostics},
            'assertions': assertions}
