"""Run the normal directory create, write, close, reopen and verify lifecycle."""

import os

from lurker_lab.suites.planning.catalog import assertion
from .directory_payload import directory_payload_actions
from .directory_payload_case import execute_directory_payload

PHASES = ('write', 'append', 'verify')


def directory_lifecycle_assertions(filesystem, names, *, mount_checks=()):
    checks = [assertion(name) for name in (*names, 'pinned-inputs-match', 'native-inventory-readable',
                                           f'plain-{filesystem}-backing', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('ciphertext-directory-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-mount-identified')))
        checks.extend(assertion(phase + '-' + name) for name in mount_checks)
        checks.extend(assertion(phase + '-payload-' + action) for action in directory_payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-payload-' + action) for action in directory_payload_actions('namespace'))
        if phase == 'verify':
            checks.extend(assertion(name) for name in ('directory-owner-access', 'directory-unrelated-access-denied',
                                                       'directory-feature-observations-recorded'))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    checks.extend(assertion(name) for name in (f'plain-{filesystem}-retired', 'native-inventory-restored', 'cleanup-complete'))
    return checks


def exercise_directory_lifecycle(lifecycle, secret, access_observations, *, mount_observations=None,
                                 reboot=False, resumed=False):
    case = lifecycle.case
    if not resumed:
        lifecycle.create_vault(secret)
    for phase in ('verify',) if resumed else PHASES:
        lifecycle.reopen = phase != 'write'
        lifecycle.terminal(phase, 'mount', [lifecycle.vault, lifecycle.point], secret)
        try:
            native = lifecycle.observe_mount()
            case.add_evidence(phase + '-native-mount', native)
            matches = lifecycle.backing_action('observe', phase + '-backing') == lifecycle.backing
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence(phase + '-mount-error', {'problem': str(error)})
            matches = False
        case.check(phase + '-mount-identified', matches)
        if mount_observations is not None:
            mount_observations(phase, native)
        execute_directory_payload(lifecycle, phase, native)
        if phase == 'write' and not reboot:
            execute_directory_payload(lifecycle, 'namespace', native)
        if phase == 'verify':
            access_observations(lifecycle, native)
        try:
            matches = (lifecycle.observe_mount() == native
                       and lifecycle.backing_action('observe', phase + '-backing-before-close') == lifecycle.backing)
        except (OSError, ValueError, TypeError, KeyError) as error:
            case.add_evidence(phase + '-close-mount-error', {'problem': str(error)})
            matches = False
        if phase == 'append' and reboot:
            case.check('append-volume-before-reboot', matches)
            return
        case.check(phase + '-volume-before-close', matches)
        case.command(phase + '-close-exit', lifecycle.close_argv(), case.work, lifecycle.environment)
        case.check(phase + '-detached', not os.path.ismount(lifecycle.point) and not lifecycle.session_remains())
