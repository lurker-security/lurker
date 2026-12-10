"""Verify ordinary close refusal while the assigned Linux directory vault is busy."""

import os
import platform

from .age_passphrase import terminal_check
from .catalog import assertion
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import MountGuard
from .mounted_preferences import CONTENTS, check_records
from .payload_files import PayloadDirectory
from .storage_inventory import capture_storage


OPERATION = 'linux-directory-busy-close'
DIAGNOSTIC = 'Directory is busy or native unmount failed; session preserved. Close consumers and retry.'


def linux_directory_busy_recipe(host, backend):
    recipe = linux_preferences_recipe(host, backend)
    recipe.update(id='V06', suite='storage', operation=OPERATION, key=recipe['key'].replace('/R02/', '/V06/'))
    recipe['parameters']['private_diagnostics'] = {'busy': {'busy-close-refused': DIAGNOSTIC}}
    checks = recipe['assertions']
    offset = next(index + 1 for index, check in enumerate(checks) if check['id'] == 'first-preferences-match')
    checks[offset:offset] = [assertion('busy-inventory-readable'), assertion('busy-consumer-admitted'),
                             assertion('busy-terminal-protocol'), assertion('busy-exit', 1),
                             assertion('busy-diagnostic'), assertion('busy-source-and-mount-unchanged'),
                             assertion('busy-payload-unchanged'), assertion('busy-consumer-released')]
    return recipe


class LinuxDirectoryBusy(LinuxPreferences):
    def exercise(self, secret):
        super().exercise(secret, after_first_payload=self.busy_close)

    def busy_close(self, _secret, native):
        case = self.case
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'directory-busy-before')
        case.check('busy-inventory-readable', before.get('valid') is True)
        original = open_mount_directory(os.getcwd())
        try:
            with MountGuard(str(self.point), native, self.identity.uid) as guard:
                os.fchdir(guard.descriptor)
                try:
                    cwd = mount_root_metadata(os.stat('.'))
                    held = os.getcwd() == str(self.point) and cwd == native['root'] and guard.check(writable=True) == native
                    case.add_evidence('busy-directory-consumer', {'pid': os.getpid(), 'root': cwd, 'admitted': held})
                    case.check('busy-consumer-admitted', held)
                    result = case.private_operation('busy', self.close_argv(), case.work, self.environment, self.inputs,
                                                    timeout_seconds=120)
                    terminal_check(case, 'busy-terminal-protocol', result)
                    case.check('busy-exit', result['exit'])
                    case.check('busy-diagnostic', result['diagnostics'].get('busy-close-refused') is True)
                    try:
                        _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'directory-busy-after')
                        same = (self.storage_restored(before, after) and self.observe_mount() == native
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


def linux_directory_busy_case(case, inputs, identity, state, owner):
    expected = linux_directory_busy_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory busy close requires its original Linux login and recipe')
    LinuxDirectoryBusy(case, inputs, identity, state, owner).run()
