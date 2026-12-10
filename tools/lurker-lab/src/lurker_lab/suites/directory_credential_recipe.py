"""Freeze the R07 credential checks for the default CryFS directory vault."""

import secrets

from .catalog import assertion
from .terminal_credentials import PASSPHRASE_ENTRY


REFUSALS = ('trimmed-password', 'empty-password', 'cancelled-create')


def credential_entry_secret():
    return ('  ' + secrets.token_urlsafe(24) + ' 密碼  ').encode('utf-8')


def directory_credential_recipe(preferences):
    if preferences['id'] != 'R02' or preferences['parameters']['backend'] != 'cryfs':
        raise ValueError('R07 requires the assigned default CryFS directory route')
    mac = preferences['host'] == 'macos'
    key = preferences['key'].replace('/R02/', '/R07/')
    checks = preferences['assertions'][:6]
    for name, expected in (('credential-open-terminal-protocol', True), ('credential-open-exit', 0),
                           ('credential-open-mount-identified', True), ('credential-open-volume-before-close', True),
                           ('credential-open-close-exit', 0), ('credential-open-detached', True)):
        checks.append(assertion(name, expected))
    if not mac:
        for name in REFUSALS:
            checks.extend((assertion(name + '-terminal-protocol'), assertion(name + '-exit', 1),
                           assertion(name + '-publication-absent')))
    tail = 1 if mac else 3
    checks.extend(preferences['assertions'][-tail:])
    parameters = preferences['parameters'] | {'terminal_input': PASSPHRASE_ENTRY}
    if mac:
        key = key.removesuffix('/default') + '/happy-only'
        parameters['negative_policy'] = 'excluded-physical-mac'
    return preferences | {'id': 'R07', 'key': key, 'parameters': parameters, 'assertions': checks}


def macos_credential_refusal_recipe(preferences):
    original = directory_credential_recipe(preferences)
    if original['host'] != 'macos':
        raise ValueError('The R07 negative policy applies to the shared Mac')
    return original | {'key': original['key'].removesuffix('/happy-only') + '/negative-policy-blocked',
                       'requires': [], 'parameters': original['parameters'] | {'negative_policy': 'physical-mac-happy-only'},
                       'assertions': [assertion(name + '-publication-absent') for name in REFUSALS]}
