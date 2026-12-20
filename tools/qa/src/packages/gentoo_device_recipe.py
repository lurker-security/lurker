"""Freeze the Gentoo distribution case for the installed Portage candidate."""

from lurker_lab.suites.planning.catalog import DIMENSIONS, assertion, key_for
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.schema import case_key


def gentoo_device_recipe():
    host = 'gentoo'
    dimensions = dict.fromkeys(DIMENSIONS, 'none')
    dimensions.update(backend='luks', filesystem='ufs1', role='container', source='device',
                      privilege='mixed', frontend='cli', credential='keyfile', cipher='aes',
                      variant='portage-owned-loop')
    key = '/'.join((host, 'D06', *(dimensions[name] for name in DIMENSIONS)))
    case_key(key)
    steps = [assertion(name) for name in (
        'installed-artifact-match', 'portage-distfile-match', 'portage-use-flags-bound',
        'ufs-driver-selected', 'pinned-inputs-match', 'storage-inventory-readable',
        'device-fixture-ready', 'device-identity-before-create')]
    steps += [assertion('create-exit', 0), assertion('device-luks2-profile-match')]
    for phase in ('write', 'append', 'verify'):
        steps += [
            assertion('device-identity-before-open-' + phase),
            assertion('open-' + phase + '-exit', 0),
            assertion('open-' + phase + '-mounted-chain-match'),
            assertion('open-' + phase + '-driver-match'),
        ]
        steps += [assertion('payload-' + phase + '-' + action) for action in payload_actions(phase)]
        steps += [
            assertion('payload-' + phase + '-source-chain-stable'),
            assertion('close-' + phase + '-exit', 0),
            assertion('close-' + phase + '-native-resources-released'),
        ]
    steps += [assertion(name) for name in (
        'installed-source-unchanged', 'device-released', 'native-inventory-restored', 'cleanup-complete')]
    return {
        'schema': 1, 'key': key, 'id': 'D06', 'host': host, 'suite': 'platform',
        'operation': 'gentoo-ufs1-device', 'artifact_kind': 'installed',
        'timeout_seconds': 7200, 'requires': [key_for(host, 'B05')], 'fixture': 'owned-loop',
        'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-device',
        'parameters': {
            'profile': {'backend': 'luks', 'filesystem': 'ufs1', 'cipher': 'aes', 'source': 'device',
                        'fixture_bytes': 536870912, 'keyfile_bytes': 32, 'physical_device_credit': False},
            'inputs': storage_sources(),
        },
        'assertions': steps,
    }
