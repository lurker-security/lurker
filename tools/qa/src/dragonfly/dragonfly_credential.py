"""Check private password entry on a native DragonFly LUKS1 file."""

import os
from pathlib import Path

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.bsd.bsd_passphrase_refusal import ROUTES
from lurker_lab.suites.directories.directory_credential_recipe import REFUSALS
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe
from lurker_lab.suites.storage.storage_refusal_observation import closed_ciphertext_digest, observe_closed_refusal


def dragonfly_credential_recipe():
    recipe = storage_smoke_recipe('dragonflybsd', 'S03')
    key = recipe['key'].replace('/S03/', '/R07/').replace('/container/', '/inner/')
    checks = recipe['assertions']
    offset = next(i for i, check in enumerate(checks) if check['id'] == 'open-append-installed-source-match')
    extra = [assertion('credential-source-admitted')]
    for name in REFUSALS:
        extra.extend((assertion(name + '-installed-source-match'), assertion(name + '-terminal-protocol'),
                      assertion(name + '-exit', 1), assertion(name + '-diagnostic'),
                      assertion(name + '-publication-absent'), assertion(name + '-ciphertext-stable')))
    checks[offset:offset] = extra
    diagnostics = {'trimmed-password': {'refusal': ROUTES['dragonflybsd'][1]},
                   'empty-password': {'refusal': 'Passphrase must be non-empty and contain no NUL or newline characters.'},
                   'cancelled-create': {'refusal': 'Read passphrase: Passphrase entry cancelled'}}
    recipe['parameters'].update(terminal_input=PASSPHRASE_ENTRY, credential_generation='random-utf8-with-spaces',
                                private_diagnostics=diagnostics)
    return recipe | {'id': 'R07', 'key': key, 'suite': 'regression'}


def observe_credential_refusals(case, frontend, fixture, secret):
    """Check refusals after the first close. Keep the original image for the next open."""
    claim = fixture.claim
    image, point = claim['image'], claim['mountpoint']
    if (not matches_recipe(case, dragonfly_credential_recipe()) or frontend.case is not case or fixture.case is not case
            or case.retained or fixture.uncertain or frontend.binding != (image, point)
            or fixture.state['status'] != 'closed' or fixture.state['next_phase'] != 1
            or frontend.next_action != 3 or frontend.last_dispatched != 'close-write'
            or not secret.startswith(b' ') or not secret.endswith(b' ') or secret.isascii()):
        raise ValueError('DragonFly R07 requires the original closed vault and its exact password')
    cancelled = str(Path(image).with_name('cancelled'))
    original = closed_ciphertext_digest(fixture)
    case.check('credential-source-admitted', original is not None and not os.path.lexists(cancelled))
    attempts = (('open-write', image, secret.strip()), ('open-write', image, b''), ('create', cancelled, None))
    for name, (action, source, value) in zip(REFUSALS, attempts, strict=True):
        installed = installed_package_unchanged(frontend.state)
        case.check(name + '-installed-source-match', installed['bytes_match'] is True and installed['admin_owned'] is True)
        argv = frontend.command_argv(action, source, point)
        result = case.private_terminal_operation(name, argv, case.work, fixture.environment, fixture.inputs,
                                                 ['Passphrase: '], [value], timeout_seconds=300,
                                                 credential_mode=PASSPHRASE_ENTRY)
        closed, unchanged = observe_closed_refusal(case, fixture, result, original, ROUTES['dragonflybsd'][2], name)
        terminal_check(case, name + '-terminal-protocol', result)
        case.check(name + '-exit', result['exit'])
        case.check(name + '-diagnostic', result['diagnostics'].get('refusal') is True)
        case.check(name + '-publication-absent', closed and not os.path.lexists(cancelled))
        case.check(name + '-ciphertext-stable', unchanged)
