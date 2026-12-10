"""Refuse both names of an already open Linux directory vault."""

import os
import platform

from .age_passphrase import terminal_check
from .catalog import assertion
from .directory_preferences import case_sessions
from .linux_preferences import LinuxPreferences, linux_preferences_recipe
from .mount_paths import mount_root_metadata
from .mounted_identity import MountGuard
from .mounted_preferences import CONTENTS, check_records
from .payload_files import PayloadDirectory


OPERATION = 'linux-directory-duplicate'
PATHS = ('same-source', 'alias-source')
DIAGNOSTIC = 'Vault already has an active or recoverable session; close it before reopening.'


def linux_directory_duplicate_recipe(host, backend):
    recipe = linux_preferences_recipe(host, backend)
    recipe.update(id='V05', suite='storage', operation=OPERATION, key=recipe['key'].replace('/R02/', '/V05/'))
    recipe['parameters']['private_diagnostics'] = {name: {'duplicate-vault': DIAGNOSTIC} for name in PATHS}
    checks = recipe['assertions']
    offset = next(index + 1 for index, check in enumerate(checks) if check['id'] == 'first-preferences-match')
    added = [assertion('duplicate-alias-matches')]
    for name in PATHS:
        added.extend((assertion(name + '-terminal-protocol'), assertion(name + '-exit', 1),
                      assertion(name + '-diagnostic'), assertion(name + '-source-and-mount-unchanged'),
                      assertion(name + '-payload-unchanged')))
    checks[offset:offset] = added
    return recipe


class LinuxDirectoryDuplicate(LinuxPreferences):
    def exercise(self, secret):
        super().exercise(secret, after_first_payload=self.duplicate_opens)

    def duplicate_opens(self, secret, native):
        case = self.case
        alias = self.vault.with_name('vault-alias')
        alias.symlink_to(self.vault.name, target_is_directory=True)
        other = self.point.with_name('duplicate-mount')
        other.mkdir(mode=0o700)
        underlay = mount_root_metadata(other.lstat())
        case.check('duplicate-alias-matches', alias.is_symlink() and alias.resolve(strict=True) == self.vault
                   and mount_root_metadata(alias.stat()) == self.cipher)
        for label, source in zip(PATHS, (self.vault, alias), strict=True):
            argv = self.cli_argv('mount', [source, other])
            result = case.private_terminal_operation(label, argv, case.work, self.environment, self.inputs,
                                                     ['Passphrase: '], [secret], timeout_seconds=120)
            terminal_check(case, label + '-terminal-protocol', result)
            case.check(label + '-exit', result['exit'])
            case.check(label + '-diagnostic', result['diagnostics'].get('duplicate-vault') is True)
            try:
                [session] = case_sessions(self.vault, other)
                same = (self.observe_mount() == native and alias.resolve(strict=True) == self.vault
                        and not os.path.ismount(other) and mount_root_metadata(other.lstat()) == underlay
                        and session['mountpoint'] == str(self.point))
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(label + '-mount-error', {'problem': str(error)})
                same = False
            case.check(label + '-source-and-mount-unchanged', same)
            try:
                with MountGuard(str(self.point), native, self.identity.uid) as guard, PayloadDirectory(guard) as payload:
                    observed = check_records(payload, CONTENTS['first'])
            except (OSError, ValueError) as error:
                observed = {'error_type': type(error).__name__}
            case.add_evidence(label + '-original-payload', observed)
            case.check(label + '-payload-unchanged', observed.get('entries') == 2)


def linux_directory_duplicate_case(case, inputs, identity, state, owner):
    expected = linux_directory_duplicate_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory duplicate open requires its original Linux login and recipe')
    LinuxDirectoryDuplicate(case, inputs, identity, state, owner).run()
