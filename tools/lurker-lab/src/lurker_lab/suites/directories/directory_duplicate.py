"""Check that another name for an open directory vault cannot open it again."""

import os

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_preferences import CONTENTS, check_records
from lurker_lab.suites.storage.payload_files import PayloadDirectory


PATHS = ('same-source', 'alias-source')
FOLDER_DIAGNOSTIC = 'Vault already has an active or recoverable session; close it before reopening.'
PEFS_DIAGNOSTIC = 'Container has an active or recoverable BSD session; close it first.'


def directory_duplicate_recipe(preferences):
    if preferences['id'] != 'R02':
        raise ValueError('Duplicate open requires its assigned preferences fixture')
    diagnostic = PEFS_DIAGNOSTIC if preferences['parameters']['backend'] == 'pefs' else FOLDER_DIAGNOSTIC
    parameters = preferences['parameters'] | {'private_diagnostics': {name: {'duplicate-vault': diagnostic} for name in PATHS}}
    original = preferences['assertions']
    offset = next(index + 1 for index, check in enumerate(original) if check['id'] == 'first-preferences-match')
    checks = [assertion('duplicate-alias-matches')]
    for name in PATHS:
        checks.extend((assertion(name + '-terminal-protocol'), assertion(name + '-exit', 1),
                       assertion(name + '-diagnostic'), assertion(name + '-source-and-mount-unchanged'),
                       assertion(name + '-payload-unchanged')))
    return preferences | {'id': 'V05', 'suite': 'storage', 'key': preferences['key'].replace('/R02/', '/V05/'),
                          'parameters': parameters, 'assertions': original[:offset] + checks + original[offset:]}


def exercise_duplicate_opens(preferences, secret, native):
    case = preferences.case
    environment, inputs = preferences.environment, preferences.inputs
    alias = preferences.vault.with_name('vault-alias')
    alias.symlink_to(preferences.vault.name, target_is_directory=True)
    other = preferences.duplicate_mountpoint()
    other.mkdir(mode=0o700)
    underlay = mount_root_metadata(other.lstat())
    case.check('duplicate-alias-matches', alias.is_symlink() and alias.resolve(strict=True) == preferences.vault
               and mount_root_metadata(alias.stat()) == preferences.cipher)
    for label, source in zip(PATHS, (preferences.vault, alias), strict=True):
        argv = preferences.cli_argv('mount', [source, other])
        if preferences.backend == 'pefs':
            result = case.private_operation(label, argv, case.work, environment, inputs, timeout_seconds=120)
        else:
            result = case.private_terminal_operation(label, argv, case.work, environment, inputs,
                                                     ['Passphrase: '], [secret], timeout_seconds=120)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])
        case.check(label + '-diagnostic', result['diagnostics'].get('duplicate-vault') is True)
        try:
            unchanged = (alias.resolve(strict=True) == preferences.vault and not os.path.ismount(other)
                         and mount_root_metadata(other.lstat()) == underlay
                         and preferences.original_duplicate_mount(other, native))
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence(label + '-mount-error', {'problem': str(error)})
            unchanged = False
        case.check(label + '-source-and-mount-unchanged', unchanged)
        try:
            with MountGuard(str(preferences.point), native, preferences.identity.uid, preferences.probe) as guard:
                with PayloadDirectory(guard) as payload:
                    observed = check_records(payload, CONTENTS['first'])
        except (OSError, ValueError) as error:
            observed = {'error_type': type(error).__name__}
        case.add_evidence(label + '-original-payload', observed)
        case.check(label + '-payload-unchanged', observed.get('entries') == 2)
