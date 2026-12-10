"""Check the installed Linux directory vault on a verified plain Btrfs fixture."""

import os
import platform

from .catalog import LINUX, assertion
from .directory_preferences import directory_preferences_recipe
from .linux_directory_access import directory_access_and_features
from .directory_payload import directory_payload_actions
from .directory_payload_case import execute_directory_payload
from .linux_preferences import LinuxPreferences
from .linux_plain_btrfs import FORMATTERS
from .opensuse_ufs2_access import unrelated_account
from .payload_spec import storage_sources
from .qualification_scope import DIRECTORY_ENGINES
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-directory-lifecycle'
PHASES = ('write', 'append', 'verify')


def linux_directory_lifecycle_recipe(host, backend, filesystem='btrfs', *, identifier='V02'):
    if (host not in LINUX or backend not in DIRECTORY_ENGINES or filesystem not in {*FORMATTERS, 'ufs2'}
            or identifier not in ('V02', 'L05') or identifier == 'L05' and filesystem != 'ufs2'):
        raise ValueError('Directory lifecycle requires its assigned Linux host and engine')
    recipe = directory_preferences_recipe(host, backend, filesystem, OPERATION)
    recipe.update(id=identifier, suite='platform' if identifier == 'L05' else 'storage',
                  key=recipe['key'].replace('/R02/', f'/{identifier}/'))
    recipe['parameters']['inputs'] = storage_sources()
    if filesystem != 'btrfs':
        recipe['parameters']['filesystem'] = filesystem
    names = ['installed-artifact-match']
    if filesystem == 'ntfs':
        names.append('native-ntfs-ready')
    if filesystem == 'ufs2':
        names.extend(('corrected-ufs2-driver-match', 'ufs-formatter-ready'))
    names.extend(('pinned-inputs-match', 'native-inventory-readable', f'plain-{filesystem}-backing', 'create-terminal-protocol'))
    checks = [assertion(name) for name in names]
    checks.extend((assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        for action in directory_payload_actions(phase):
            checks.append(assertion(phase + '-payload-' + action))
        if phase == 'write':
            checks.extend(assertion('namespace-payload-' + action) for action in directory_payload_actions('namespace'))
        if phase == 'verify':
            checks.extend(assertion(name) for name in ('directory-owner-access', 'directory-unrelated-access-denied',
                                                       'directory-feature-observations-recorded'))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.extend(assertion(name) for name in (f'plain-{filesystem}-retired', 'native-inventory-restored', 'cleanup-complete'))
    recipe['assertions'] = checks
    return recipe


class LinuxDirectoryLifecycle(LinuxPreferences):
    reopen = False

    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        try:
            self.unrelated = unrelated_account()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def cli_argv(self, action, operands):
        if action == 'mount' and self.reopen:
            return [self.cli, action, '--type', 'auto', *map(str, operands)]
        return super().cli_argv(action, operands)

    def payload(self, phase, mount):
        return execute_directory_payload(self, phase, mount)

    def exercise(self, secret):
        case = self.case
        self.create_vault(secret)
        for phase in PHASES:
            self.reopen = phase != 'write'
            self.terminal(phase, 'mount', [self.vault, self.point], secret)
            try:
                native = self.observe_mount()
                case.add_evidence(phase + '-native-mount', native)
                matches = self.backing_action('observe', phase + '-backing') == self.backing
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-mount-error', {'problem': str(error)})
                matches = False
            case.check(phase + '-mount-identified', matches)
            self.payload(phase, native)
            if phase == 'write':
                self.payload('namespace', native)
            if phase == 'verify':
                directory_access_and_features(self, native, self.unrelated)
            try:
                matches = (self.observe_mount() == native
                           and self.backing_action('observe', phase + '-backing-before-close') == self.backing)
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence(phase + '-close-mount-error', {'problem': str(error)})
                matches = False
            case.check(phase + '-volume-before-close', matches)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-detached', not os.path.ismount(self.point) and not self.session_remains())


def linux_directory_lifecycle_case(case, inputs, identity, state, owner, archive):
    parameters = case.recipe['parameters']
    expected = linux_directory_lifecycle_recipe(identity.host_id, parameters['backend'], parameters.get('filesystem', 'btrfs'),
                                                identifier=case.recipe['id'])
    if (identity.system != platform.system() or identity.system != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory lifecycle requires its original Linux login and recipe')
    lifecycle = LinuxDirectoryLifecycle(case, inputs, identity, state, owner)
    prepare_storage_case_inputs(case, archive)
    lifecycle.run()
