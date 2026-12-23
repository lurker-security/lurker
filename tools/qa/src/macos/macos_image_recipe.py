"""Freeze the regular-file M01 case for macOS."""

import hashlib

from lurker_lab.suites.planning.catalog import assertion, key_for


OPERATION = 'macos-native-image'
BACKENDS = ('apple',)
PAYLOAD = b'Lurker M01 native image persistence\n'
SIZE_GB = '0.25'
APPLE_CREATE_PROFILE = {'version': 2, 'cipher': 'aes-cbc', 'key_bits': 256, 'block_bytes': 512,
                        'credential': 'passphrase', 'key_entries': 1}


def macos_image_recipe(backend):
    if backend not in BACKENDS:
        raise ValueError('M01 requires the Apple encrypted disk image route')
    assertions = [assertion('installed-artifact-match'), assertion('native-inventory-readable'),
                  assertion('create-terminal-protocol'), assertion('create-exit', 0),
                  assertion('private-image-created'), assertion('create-left-image-detached'),
                  assertion('image-level-encryption', True)]
    assertions.extend((assertion('open-terminal-protocol'), assertion('open-exit', 0),
                       assertion('mounted-volume-identified'), assertion('native-payload-written'),
                       assertion('volume-identity-before-close'), assertion('close-exit', 0),
                       assertion('first-close-detached')))
    assertions.extend((assertion('reopen-terminal-protocol'), assertion('reopen-exit', 0),
                       assertion('reopened-volume-identified'), assertion('reopened-payload-digest'),
                       assertion('volume-identity-before-final-close'), assertion('final-close-exit', 0),
                       assertion('final-close-detached'), assertion('cleanup-complete')))
    parameters = {'backend': backend, 'filesystem': 'apfs', 'size_gb': SIZE_GB,
                  'image_encrypted': True, 'volume_encrypted': False, 'payload_sha256': hashlib.sha256(PAYLOAD).hexdigest()}
    return {'schema': 1, 'key': f'macos/M01/{backend}/apfs/inner/file/login-user/cli/passphrase/aes/default',
            'host': 'macos', 'id': 'M01', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 600, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': parameters, 'assertions': assertions}


def macos_image_metadata_recipe(backend):
    recipe = macos_image_recipe(backend)
    checks = recipe['assertions']
    checks.insert(7, assertion('apple-image-create-profile-match'))
    parameters = recipe['parameters'] | {'native_profile': dict(APPLE_CREATE_PROFILE)}
    return recipe | {'id': 'V09', 'key': recipe['key'].replace('/M01/', '/V09/'), 'assertions': checks,
                     'parameters': parameters}
