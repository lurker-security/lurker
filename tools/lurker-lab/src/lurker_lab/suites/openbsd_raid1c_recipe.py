"""Freeze the OpenBSD RAID1C metadata and credential refusal cases."""

from .catalog import assertion, key_for
from .openbsd_softraid_recipe import PROFILE as CRYPTO_PROFILE


OPERATION = 'openbsd-raid1c-metadata'
REFUSAL_OPERATION = 'openbsd-raid1c-refusal'
REOPEN_CHECKS = (assertion('reopen-terminal-protocol'), assertion('reopen-exit', 0),
                 assertion('reopened-original-ffs2-and-members'), assertion('reopened-payload-match'),
                 assertion('reopen-close-exit', 0), assertion('reopen-resources-released'))


def openbsd_raid1c_metadata_recipe():
    host = 'openbsd'
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable',
                                           'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('created-members-and-descriptor'),
                   assertion('created-native-resources-released'), assertion('native-profiles-match'),
                   assertion('open-terminal-protocol'), assertion('open-exit', 0),
                   assertion('original-ffs2-and-both-members-authenticated'), assertion('close-exit', 0),
                   assertion('native-resources-released'), assertion('native-profiles-stable'), assertion('cleanup-complete')))
    profile = {name: value for name, value in CRYPTO_PROFILE.items() if name != 'member_index'}
    profile.update(format='raid1c', member_count=2)
    return {'schema': 1, 'key': 'openbsd/V09/raid1c/ufs2/inner/file/mixed/cli/passphrase/aes/default',
            'host': host, 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'native_profile': profile}, 'assertions': checks}


def openbsd_raid1c_passphrase_recipe():
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='V04', key=recipe['key'].replace('/V09/', '/V04/'), operation=REFUSAL_OPERATION)
    recipe['parameters']['private_diagnostics'] = {'wrong-passphrase': {
        'authentication': 'softraid0: incorrect key or passphrase'}}
    checks = recipe['assertions']
    before_close = next(index for index, item in enumerate(checks) if item['id'] == 'close-exit')
    checks.insert(before_close, assertion('written-payload-match'))
    before_final = next(index for index, item in enumerate(checks) if item['id'] == 'native-profiles-stable')
    checks[before_final:before_final] = [
        assertion('wrong-passphrase-terminal-protocol'), assertion('wrong-passphrase-refused'),
        assertion('wrong-passphrase-native-state-preserved'), assertion('wrong-passphrase-members-preserved'),
        *REOPEN_CHECKS,
    ]
    return recipe


def openbsd_raid1c_busy_recipe():
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='V06', key=recipe['key'].replace('/V09/', '/V06/'), operation=REFUSAL_OPERATION)
    recipe['parameters']['private_diagnostics'] = {'busy-close': {
        'device-busy': 'Device busy', 'resource-busy': 'Device or resource busy'}}
    checks = recipe['assertions']
    before_close = next(index for index, item in enumerate(checks) if item['id'] == 'close-exit')
    checks[before_close:before_close] = [assertion(name) for name in (
        'written-payload-match', 'busy-consumer-admitted', 'busy-close-terminal-protocol', 'busy-close-refused',
        'busy-original-mount-and-members', 'busy-payload-unchanged', 'busy-consumer-released')]
    before_final = next(index for index, item in enumerate(checks) if item['id'] == 'native-profiles-stable')
    checks[before_final:before_final] = REOPEN_CHECKS
    return recipe
