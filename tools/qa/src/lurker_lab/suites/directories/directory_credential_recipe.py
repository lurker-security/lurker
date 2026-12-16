"""Freeze the R07 credential checks for the default CryFS directory vault."""

import secrets

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY


REFUSALS = ('trimmed-password', 'empty-password', 'cancelled-create')


def credential_entry_secret():
    return ('  ' + secrets.token_urlsafe(24) + ' 密碼  ').encode('utf-8')


def directory_credential_recipe(preferences, *, mac_refusals=False):
    if preferences['id'] != 'R02' or preferences['parameters']['backend'] != 'cryfs':
        raise ValueError('R07 requires the assigned default CryFS directory route')
    mac = preferences['host'] == 'macos'
    if mac_refusals and not mac:
        raise ValueError('The separate R07 refusal variant requires macOS')
    key = preferences['key'].replace('/R02/', '/R07/')
    checks = preferences['assertions'][:6]
    for name, expected in (('credential-open-terminal-protocol', True), ('credential-open-exit', 0),
                           ('credential-open-mount-identified', True), ('credential-open-volume-before-close', True),
                           ('credential-open-close-exit', 0), ('credential-open-detached', True)):
        checks.append(assertion(name, expected))
    if not mac or mac_refusals:
        for name in REFUSALS:
            checks.extend((assertion(name + '-terminal-protocol'), assertion(name + '-exit', 1),
                           assertion(name + '-publication-absent')))
    tail = 1 if mac else 3
    checks.extend(preferences['assertions'][-tail:])
    parameters = preferences['parameters'] | {'terminal_input': PASSPHRASE_ENTRY}
    if mac:
        key = key.removesuffix('/default') + ('/credential-refusals' if mac_refusals else '/happy-only')
        parameters['credential_refusals'] = mac_refusals
    return preferences | {'id': 'R07', 'key': key, 'parameters': parameters, 'assertions': checks}


def macos_credential_refusal_recipe(preferences):
    return directory_credential_recipe(preferences, mac_refusals=True)
