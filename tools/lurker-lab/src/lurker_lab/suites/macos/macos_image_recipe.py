"""Freeze the two regular-file M01 cases for macOS."""

import hashlib

from lurker_lab.suites.planning.catalog import assertion, key_for


OPERATION = 'macos-native-image'
BACKENDS = ('apple', 'apfs')
PAYLOAD = b'Lurker M01 native image persistence\n'
SIZE_GB = '0.25'
APFS_CREATE_PROFILE = {'encrypted': True, 'locked': True, 'encryption_migration': False, 'roles': []}
APPLE_CREATE_PROFILE = {'version': 2, 'cipher': 'aes-cbc', 'key_bits': 256, 'block_bytes': 512,
                        'credential': 'passphrase', 'key_entries': 1}


def macos_image_recipe(backend):
    if backend not in BACKENDS:
        raise ValueError('M01 requires the Apple image or native APFS file route')
    volume_encrypted = backend == 'apfs'
    assertions = [assertion('installed-artifact-match'), assertion('native-inventory-readable'),
                  assertion('create-terminal-protocol'), assertion('create-exit', 0),
                  assertion('private-image-created'), assertion('create-left-image-detached'),
                  assertion('image-level-encryption', not volume_encrypted)]
    if volume_encrypted:
        assertions.append(assertion('new-apfs-volume-locked'))
    initial_contents = 'mounted-root-permissions-recorded' if volume_encrypted else 'native-payload-written'
    reopened_contents = 'reopened-root-permissions-match' if volume_encrypted else 'reopened-payload-digest'
    assertions.extend((assertion('open-terminal-protocol'), assertion('open-exit', 0),
                       assertion('mounted-volume-identified'), assertion(initial_contents),
                       assertion('volume-identity-before-close'), assertion('close-exit', 0),
                       assertion('first-close-detached')))
    if volume_encrypted:
        assertions.append(assertion('closed-apfs-volume-locked'))
    assertions.extend((assertion('reopen-terminal-protocol'), assertion('reopen-exit', 0),
                       assertion('reopened-volume-identified'), assertion(reopened_contents),
                       assertion('volume-identity-before-final-close'), assertion('final-close-exit', 0),
                       assertion('final-close-detached'), assertion('cleanup-complete')))
    parameters = {'backend': backend, 'filesystem': 'apfs', 'size_gb': SIZE_GB,
                  'image_encrypted': not volume_encrypted, 'volume_encrypted': volume_encrypted}
    if not volume_encrypted:
        parameters['payload_sha256'] = hashlib.sha256(PAYLOAD).hexdigest()
    return {'schema': 1, 'key': f'macos/M01/{backend}/apfs/inner/file/login-user/cli/passphrase/aes/default',
            'host': 'macos', 'id': 'M01', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 600, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': parameters, 'assertions': assertions}


def macos_image_metadata_recipe(backend):
    recipe = macos_image_recipe(backend)
    checks = recipe['assertions']
    if backend == 'apfs':
        checks = checks[:8] + [assertion('native-apfs-create-profile-match'), assertion('cleanup-complete')]
    else:
        checks.insert(7, assertion('apple-image-create-profile-match'))
    profile = APFS_CREATE_PROFILE if backend == 'apfs' else APPLE_CREATE_PROFILE
    parameters = recipe['parameters'] | {'native_profile': dict(profile)}
    return recipe | {'id': 'V09', 'key': recipe['key'].replace('/M01/', '/V09/'), 'assertions': checks,
                     'parameters': parameters}
