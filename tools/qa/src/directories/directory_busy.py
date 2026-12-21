"""Check that normal close preserves a busy directory vault."""

import os

from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_preferences import CONTENTS, check_records
from lurker_lab.suites.storage.payload_files import PayloadDirectory
from lurker_lab.suites.storage.storage_inventory import capture_storage


DIAGNOSTIC = 'Directory is busy or native unmount failed; session preserved. Close consumers and retry.'


def directory_busy_recipe(preferences):
    if preferences['id'] != 'R02':
        raise ValueError('Busy close requires its assigned preferences fixture')
    original = preferences['assertions']
    offset = next(index + 1 for index, check in enumerate(original) if check['id'] == 'first-preferences-match')
    checks = [assertion('busy-inventory-readable'), assertion('busy-consumer-admitted'),
              assertion('busy-terminal-protocol'), assertion('busy-exit', 1), assertion('busy-diagnostic'),
              assertion('busy-source-and-mount-unchanged'), assertion('busy-payload-unchanged'),
              assertion('busy-consumer-released')]
    diagnostic = 'Device busy' if preferences['parameters']['backend'] == 'pefs' else DIAGNOSTIC
    if preferences['host'] == 'freebsd' and preferences['parameters']['backend'] == 'cryptomator':
        diagnostic = 'Managed close was not confirmed'
    parameters = preferences['parameters'] | {'private_diagnostics': {'busy': {'busy-close-refused': diagnostic}}}
    return preferences | {'id': 'V06', 'suite': 'storage', 'key': preferences['key'].replace('/R02/', '/V06/'),
                          'parameters': parameters, 'assertions': original[:offset] + checks + original[offset:]}


def exercise_busy_close(preferences, native):
    case = preferences.case
    inputs, identity, environment = preferences.inputs, preferences.identity, preferences.environment
    _, before = capture_storage(case, inputs, identity, environment, 'directory-busy-before')
    case.check('busy-inventory-readable', before.get('valid') is True)
    original = open_mount_directory(os.getcwd())
    try:
        with MountGuard(str(preferences.point), native, identity.uid, preferences.probe) as guard:
            os.fchdir(guard.descriptor)
            try:
                cwd = mount_root_metadata(os.stat('.'))
                held = os.getcwd() == str(preferences.point) and cwd == native['root'] and guard.check(writable=True) == native
                case.add_evidence('busy-directory-consumer', {'pid': os.getpid(), 'root': cwd, 'admitted': held})
                case.check('busy-consumer-admitted', held)
                result = case.private_operation('busy', preferences.close_argv(), case.work, environment, inputs,
                                                timeout_seconds=120)
                terminal_check(case, 'busy-terminal-protocol', result)
                case.check('busy-exit', result['exit'])
                case.check('busy-diagnostic', result['diagnostics'].get('busy-close-refused') is True)
                try:
                    _, after = capture_storage(case, inputs, identity, environment, 'directory-busy-after')
                    same = (preferences.storage_restored(before, after) and preferences.observe_mount() == native
                            and mount_root_metadata(os.stat('.')) == cwd and guard.check(writable=True) == native)
                except (OSError, ValueError, TypeError, KeyError) as error:
                    case.add_evidence('busy-directory-mount-error', {'problem': str(error)})
                    same = False
                case.check('busy-source-and-mount-unchanged', same)
                try:
                    with PayloadDirectory(guard) as payload:
                        observed = check_records(payload, CONTENTS['first'])
                except (OSError, ValueError) as error:
                    observed = {'error_type': type(error).__name__}
                case.add_evidence('busy-directory-original-payload', observed)
                case.check('busy-payload-unchanged', observed.get('entries') == 2)
            finally:
                os.fchdir(original)
        released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original))
    finally:
        os.close(original)
    case.check('busy-consumer-released', released)
