"""Freeze the OpenBSD RAID1C lifecycle, metadata, and refusal cases."""

from lurker_lab.suites.bsd.bsd_file_lifecycle import BSD_FILE_ASSERTIONS, bsd_file_reboot_recipe
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from .openbsd_softraid_recipe import PROFILE as CRYPTO_PROFILE
from lurker_lab.suites.storage.payload_spec import storage_sources


OPERATION = 'openbsd-raid1c-metadata'
REFUSAL_OPERATION = 'openbsd-raid1c-refusal'
REBOOT_OPERATION = 'openbsd-raid1c-reboot'
MIRROR_DUPLICATES = ('duplicate-original', 'duplicate-primary-hardlink', 'duplicate-peer-hardlink')
SURVIVOR_SLOTS = {'primary-survives': '0', 'secondary-survives': '1'}
STORAGE_PHASES = ('write', 'append', 'verify')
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


def openbsd_raid1c_lifecycle_recipe():
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='O01', key=recipe['key'].replace('/V09/', '/O01/'), suite='platform')
    checks = recipe['assertions']
    before_close = next(index for index, item in enumerate(checks) if item['id'] == 'close-exit')
    checks.insert(before_close, assertion('written-payload-match'))
    before_final = next(index for index, item in enumerate(checks) if item['id'] == 'native-profiles-stable')
    checks[before_final:before_final] = [*REOPEN_CHECKS[:-2], assertion('session-status-matches'), *REOPEN_CHECKS[-2:]]
    return recipe


def openbsd_raid1c_storage_recipe(filesystem):
    if filesystem not in ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS):
        raise ValueError('RAID1C V01 requires an assigned native filesystem')
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='V01', key=recipe['key'].replace('/V09/raid1c/ufs2/', f'/V01/raid1c/{filesystem}/'),
                  timeout_seconds=2400)
    recipe['parameters'].update(filesystem=filesystem, inputs=storage_sources())
    checks = recipe['assertions'][:8]
    checks.insert(3, assertion('pinned-inputs-match'))
    for phase in STORAGE_PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-filesystem-and-members')))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if phase == 'verify':
            checks.extend(assertion(name) for name in BSD_FILE_ASSERTIONS)
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-resources-released')))
    checks.extend(assertion(name) for name in ('native-profiles-stable', 'installed-source-unchanged', 'cleanup-complete'))
    return recipe | {'assertions': checks}


def openbsd_raid1c_reboot_recipe():
    return bsd_file_reboot_recipe(openbsd_raid1c_storage_recipe('ufs2'), REBOOT_OPERATION)


def openbsd_raid1c_survivor_recipe(route):
    if route not in SURVIVOR_SLOTS:
        raise ValueError('O02 requires one original RAID1C survivor')
    recipe = openbsd_raid1c_lifecycle_recipe()
    recipe.update(id='O02', key=recipe['key'].replace('/O01/', '/O02/').removesuffix('/default') + '/' + route,
                  operation=REFUSAL_OPERATION)
    recipe['parameters'].update(survivor=route, private_diagnostics={'ordinary-open': {
        'missing-member': 'Inspect RAID1C member' if route == 'primary-survives' else 'Source does not exist',
        'missing-file': 'No such file or directory',
    }})
    checks = recipe['assertions']
    first_reopen = next(index for index, item in enumerate(checks) if item['id'] == 'reopen-terminal-protocol')
    recipe['assertions'] = checks[:first_reopen] + [
        assertion('only-assigned-member-present'), assertion('ordinary-open-terminal-protocol'),
        assertion('ordinary-open-refused'), assertion('ordinary-open-state-preserved'),
        assertion('degraded-open-terminal-protocol'), assertion('degraded-open-exit', 0),
        assertion('degraded-original-filesystem-and-survivor'), assertion('degraded-payload-match'),
        assertion('degraded-close-exit', 0), assertion('degraded-resources-released'),
        assertion('held-member-restored'), assertion('cleanup-complete'),
    ]
    return recipe


def openbsd_raid1c_input_refusal_recipe():
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='O03', key=recipe['key'].replace('/V09/', '/O03/'), suite='platform', operation=REFUSAL_OPERATION)
    diagnostics = {
        'duplicate-member': {'identical-members': 'members must have distinct, non-empty paths'},
        'crypto-keyfile': {
            'unsupported-keyfile': 'Keyfile authentication is supported for LUKS, VeraCrypt, GELI and PEFS only.'},
    }
    recipe['parameters']['private_diagnostics'] = diagnostics
    steps = recipe['assertions']
    created = next(index for index, item in enumerate(steps) if item['id'] == 'native-profiles-match') + 1
    recipe['assertions'] = steps[:created] + [assertion(label + suffix) for label in diagnostics for suffix in (
        '-terminal-protocol', '-refused', '-native-state-preserved', '-members-preserved',
    )] + [assertion('crypto-keyfile-and-destination-preserved'), assertion('cleanup-complete')]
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


def openbsd_raid1c_duplicate_recipe():
    recipe = openbsd_raid1c_metadata_recipe()
    recipe.update(id='V05', key=recipe['key'].replace('/V09/', '/V05/'), operation=REFUSAL_OPERATION)
    diagnostic = 'Container has an active or recoverable BSD session; close it first.'
    recipe['parameters']['private_diagnostics'] = {label: {'native-session-held': diagnostic} for label in MIRROR_DUPLICATES}
    checks = recipe['assertions']
    before_close = next(index for index, item in enumerate(checks) if item['id'] == 'close-exit')
    duplicate_checks = [assertion('written-payload-match'), assertion('duplicate-fixture-ready')]
    for label in MIRROR_DUPLICATES:
        duplicate_checks.extend(assertion(label + suffix) for suffix in ('-terminal-protocol', '-refused', '-source-stable'))
    duplicate_checks.append(assertion('duplicate-leaves-retired'))
    checks[before_close:before_close] = duplicate_checks
    before_final = next(index for index, item in enumerate(checks) if item['id'] == 'native-profiles-stable')
    checks[before_final:before_final] = REOPEN_CHECKS
    return recipe
