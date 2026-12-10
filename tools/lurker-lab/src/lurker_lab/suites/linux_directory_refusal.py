"""Verify that installed directory create preserves an existing destination."""

import os
from pathlib import Path
import platform

from lurker_lab.common.records import atomic_bytes
from .age_passphrase import terminal_check
from .catalog import LINUX, assertion
from .directory_preferences import directory_preferences_recipe
from .file_objects import object_snapshot
from .linux_preferences import LinuxPreferences
from .qualification_scope import DIRECTORY_ENGINES


OPERATION = 'linux-directory-refusal'
SENTINEL = b'Lurker V07 protected directory contents\n'


def linux_directory_refusal_recipe(host, backend):
    if host not in LINUX or backend not in DIRECTORY_ENGINES:
        raise ValueError('Directory refusal requires its assigned Linux host and engine')
    recipe = directory_preferences_recipe(host, backend, 'btrfs', OPERATION)
    recipe.update(id='V07', suite='storage', key=recipe['key'].replace('/R02/', '/V07/'))
    recipe['parameters'].update(force=False, private_diagnostics={
        'refuse': {'existing-destination': 'Vault target must not already exist.'},
    })
    original = recipe['assertions']
    checks = original[:3] + [assertion('fixture-ready'), assertion('refuse-terminal-protocol'), assertion('refuse-exit', 1)]
    checks.extend(assertion(name) for name in ('refuse-diagnostic', 'destination-unchanged', 'no-active-create-session'))
    recipe['assertions'] = checks + original[-3:]
    return recipe


class LinuxDirectoryRefusal(LinuxPreferences):
    def exercise(self, _secret):
        case = self.case
        self.vault = Path(self.backing['directory']['path']) / 'existing-vault'
        self.vault.mkdir(mode=0o700)
        target = self.vault / 'protected-content'
        atomic_bytes(target, SENTINEL)
        before = {'directory': object_snapshot(self.vault), 'file': object_snapshot(target)}
        directory, entry = before['directory'], before['file']
        case.check('fixture-ready', directory.get('valid') is True and entry.get('valid') is True
                   and directory.get('kind') == 'directory' and directory.get('entries') == 1
                   and entry.get('kind') == 'regular' and entry.get('links') == 1 and entry.get('bytes') == len(SENTINEL)
                   and all(item['uid'] == self.identity.uid and item['gid'] == os.getgid()
                           and item['device'] == self.backing['directory']['device'] for item in before.values())
                   and directory['mode'] == 0o40700 and entry['mode'] == 0o100600)
        argv = self.cli_argv('create', [self.vault])
        result = case.private_terminal_operation('refuse', argv, case.work, self.environment, self.inputs,
                                                 [], [], timeout_seconds=60)
        terminal_check(case, 'refuse-terminal-protocol', result)
        case.check('refuse-exit', result['exit'])
        case.check('refuse-diagnostic', result['diagnostics'].get('existing-destination') is True)
        after = {'directory': object_snapshot(self.vault), 'file': object_snapshot(target)}
        case.add_evidence('destination-identity', {'before': before, 'after': after})
        case.check('destination-unchanged', before == after and self.backing_action('observe', 'refusal-backing') == self.backing)
        case.check('no-active-create-session', not self.session_remains() and not os.path.ismount(self.point))


def linux_directory_refusal_case(case, inputs, identity, state, owner):
    expected = linux_directory_refusal_recipe(identity.host_id, case.recipe['parameters']['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux'
            or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key']):
        raise ValueError('Directory refusal requires its original Linux login and recipe')
    LinuxDirectoryRefusal(case, inputs, identity, state, owner).run()
