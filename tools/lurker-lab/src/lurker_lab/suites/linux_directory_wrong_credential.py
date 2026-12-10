"""Verify wrong-passphrase refusal and a successful reopen of the same directory vault."""

import os
import platform

from .age_passphrase import terminal_check
from .catalog import assertion
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata
from .storage_inventory import capture_storage


OPERATION = 'linux-directory-wrong-credential'


def linux_directory_wrong_credential_recipe(host, backend):
    recipe = linux_preferences_recipe(host, backend)
    recipe.update(id='V04', suite='storage', operation=OPERATION, key=recipe['key'].replace('/R02/', '/V04/'))
    checks = recipe['assertions']
    offset = next(index + 1 for index, check in enumerate(checks) if check['id'] == 'first-detached')
    checks[offset:offset] = [assertion('wrong-inventory-readable'), assertion('wrong-terminal-protocol'),
                             assertion('wrong-exit', 1), assertion('wrong-source-unchanged'),
                             assertion('wrong-native-resources-absent')]
    return recipe


class LinuxDirectoryWrongCredential(LinuxPreferences):
    def exercise(self, secret):
        super().exercise(secret, after_first_close=self.wrong_passphrase)

    def wrong_passphrase(self, correct):
        case = self.case
        underlay = mount_root_metadata(self.point.lstat())
        _, before = capture_storage(case, self.inputs, self.identity, self.environment, 'wrong-storage-before')
        case.check('wrong-inventory-readable', before.get('valid') is True)
        argv = self.cli_argv('mount', [self.vault, self.point])
        wrong = (b'X' if correct[:1] != b'X' else b'Y') + correct[1:]
        result = case.private_terminal_operation('wrong', argv, case.work, self.environment, self.inputs,
                                                 ['Passphrase: '], [wrong], timeout_seconds=120)
        terminal_check(case, 'wrong-terminal-protocol', result)
        case.check('wrong-exit', result['exit'])
        try:
            same = (not os.path.ismount(self.point) and mount_root_metadata(self.point.lstat()) == underlay
                    and mount_root_metadata(self.vault.lstat()) == self.cipher
                    and self.backing_action('observe', 'wrong-backing') == self.backing)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence('wrong-source-error', {'problem': str(error)})
            same = False
        case.check('wrong-source-unchanged', same)
        _, after = capture_storage(case, self.inputs, self.identity, self.environment, 'wrong-storage-after')
        case.check('wrong-native-resources-absent', self.storage_restored(before, after) and not self.session_remains())


def linux_directory_wrong_credential_case(case, inputs, identity, state, owner):
    expected = linux_directory_wrong_credential_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory wrong-passphrase case requires its original Linux login and recipe')
    LinuxDirectoryWrongCredential(case, inputs, identity, state, owner).run()
