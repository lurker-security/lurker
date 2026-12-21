"""Frozen F01 and V09 cases for the installed FreeBSD GELI profiles."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.schema import case_key
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions


FILESYSTEMS = {'xfs': 512, 'btrfs': 512}
OPERATION = 'freebsd-geli-profile'
CREATE_DIAGNOSTICS = {
    'geli-command': '/sbin/geli failed',
    'ntfs-formatter': '/usr/local/sbin/mkntfs failed',
    'btrfs-converter': '/usr/local/sbin/ntfs2btrfs failed',
    'xfs-formatter': '/usr/local/sbin/mkfs.xfs failed',
    'ufs-formatter': '/sbin/newfs failed',
    'provider-geometry': 'requires the exact decrypted provider',
    'no-space': 'No space left on device',
}


def freebsd_geli_recipe(filesystem):
    if filesystem not in FILESYSTEMS:
        raise ValueError('F01 requires XFS or Btrfs')
    key = f'freebsd/F01/geli/{filesystem}/container/file/mixed/cli/passphrase/aes/profile'
    return _profile(filesystem, key, 'F01', 'platform')


def _profile(filesystem, key, identifier, suite):
    case_key(key)
    return {
        'schema': 1, 'key': key, 'id': identifier, 'host': 'freebsd', 'suite': suite, 'operation': OPERATION,
        'artifact_kind': 'installed', 'timeout_seconds': 900, 'requires': [key_for('freebsd', 'B05')],
        'fixture': 'encrypted-file', 'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
        'parameters': {'filesystem': filesystem, 'size_gb': '4' if filesystem == 'btrfs' else '0.5',
                       'frontend': 'cli', 'force': False,
                       'input_channel': 'private-hidden-terminal', 'output_policy': 'withhold',
                       'private_diagnostics': {'create': dict(CREATE_DIAGNOSTICS)}},
        'assertions': [
            assertion('installed-artifact-match'), assertion('storage-inventory-readable'),
            assertion('source-parent-admitted'), *storage_command_assertions('cli', 'create'),
            assertion('created-source-owned'), assertion('geli-sector-bytes', 4096 if filesystem == 'ufs2' else FILESYSTEMS[filesystem]),
            assertion('geli-cipher', 'aes-xts'), assertion('geli-key-bits', 256),
            assertion('geli-iterations', 600000), assertion('geli-metadata-checksum-valid'),
            assertion('closed-source-release'), assertion('installed-source-unchanged'),
            assertion('native-inventory-restored'), assertion('cleanup-complete'),
        ],
    }


def freebsd_geli_metadata_recipe(credential='passphrase'):
    if credential not in ('passphrase', 'keyfile'):
        raise ValueError('V09 requires a native GELI credential kind')
    key = f'freebsd/V09/geli/ufs2/inner/file/mixed/cli/{credential}/aes/default'
    recipe = _profile('ufs2', key, 'V09', 'storage')
    keyfile = credential == 'keyfile'
    recipe['parameters']['credential'] = credential
    if keyfile:
        recipe['parameters']['input_channel'] = 'private-binary-keyfile'
    metadata = [assertion('geli-version', 7), assertion('geli-kdf', 'keyfile' if keyfile else 'pbkdf2'),
                assertion('geli-keyslots', 1), assertion('geli-provider-bytes', 536870912)]
    checks = []
    for check in recipe['assertions']:
        label = check['id']
        checks.append(assertion('geli-iterations', -1) if keyfile and label == 'geli-iterations' else check)
        if keyfile and label == 'create-installed-source-match':
            checks.append(assertion('create-keyfile-private'))
        if keyfile and label == 'created-source-owned':
            checks.append(assertion('create-keyfile-unchanged'))
        if label == 'geli-metadata-checksum-valid':
            checks.extend(metadata)
    recipe['assertions'] = checks
    return recipe
