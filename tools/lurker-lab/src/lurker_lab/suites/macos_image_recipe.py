"""Freeze the two regular-file M01 cases for macOS."""

import hashlib

from .catalog import assertion, key_for


OPERATION = 'macos-native-image'
BACKENDS = ('apple', 'apfs')
PAYLOAD = b'Lurker M01 native image persistence\n'
SIZE_GB = '0.25'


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
    assertions.extend((assertion('open-terminal-protocol'), assertion('open-exit', 0),
                       assertion('mounted-volume-identified'), assertion('native-payload-written'),
                       assertion('volume-identity-before-close'), assertion('close-exit', 0),
                       assertion('first-close-detached')))
    if volume_encrypted:
        assertions.append(assertion('closed-apfs-volume-locked'))
    assertions.extend((assertion('reopen-terminal-protocol'), assertion('reopen-exit', 0),
                       assertion('reopened-volume-identified'), assertion('reopened-payload-digest'),
                       assertion('volume-identity-before-final-close'), assertion('final-close-exit', 0),
                       assertion('final-close-detached'), assertion('cleanup-complete')))
    return {'schema': 1, 'key': f'macos/M01/{backend}/apfs/inner/file/login-user/cli/passphrase/aes/default',
            'host': 'macos', 'id': 'M01', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 600, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': 'apfs', 'happy_only': True, 'size_gb': SIZE_GB,
                           'image_encrypted': not volume_encrypted, 'volume_encrypted': volume_encrypted,
                           'payload_sha256': hashlib.sha256(PAYLOAD).hexdigest()}, 'assertions': assertions}
