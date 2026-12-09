"""Frozen F01 and V09 cases for the installed FreeBSD GELI password profile."""

from .catalog import assertion, key_for
from .schema import case_key
from .storage_recipe import storage_command_assertions


FILESYSTEMS = {'xfs': 512, 'btrfs': 512, 'ufs2': 4096}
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
        raise ValueError('F01 requires XFS, Btrfs or UFS2')
    key = f'freebsd/F01/geli/{filesystem}/container/file/mixed/cli/passphrase/aes/profile'
    case_key(key)
    return {
        'schema': 1, 'key': key, 'id': 'F01', 'host': 'freebsd', 'suite': 'platform', 'operation': OPERATION,
        'artifact_kind': 'installed', 'timeout_seconds': 900, 'requires': [key_for('freebsd', 'B05')],
        'fixture': 'encrypted-file', 'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
        'parameters': {'filesystem': filesystem, 'size_gb': '4' if filesystem == 'btrfs' else '0.5',
                       'frontend': 'cli', 'force': False,
                       'input_channel': 'private-hidden-terminal', 'output_policy': 'withhold',
                       'private_diagnostics': {'create': dict(CREATE_DIAGNOSTICS)}},
        'assertions': [
            assertion('installed-artifact-match'), assertion('storage-inventory-readable'),
            assertion('source-parent-admitted'), *storage_command_assertions('cli', 'create'),
            assertion('created-source-owned'), assertion('geli-sector-bytes', FILESYSTEMS[filesystem]),
            assertion('geli-cipher', 'aes-xts'), assertion('geli-key-bits', 256),
            assertion('geli-iterations', 600000), assertion('geli-metadata-checksum-valid'),
            assertion('closed-source-release'), assertion('installed-source-unchanged'),
            assertion('native-inventory-restored'), assertion('cleanup-complete'),
        ],
    }


def freebsd_geli_metadata_recipe():
    recipe = freebsd_geli_recipe('ufs2')
    key = 'freebsd/V09/geli/ufs2/inner/file/mixed/cli/passphrase/aes/default'
    case_key(key)
    recipe.update(key=key, id='V09', suite='storage')
    metadata = [assertion('geli-version', 7), assertion('geli-kdf', 'pbkdf2'),
                assertion('geli-keyslots', 1), assertion('geli-provider-bytes', 536870912)]
    checks = recipe['assertions']
    after_checksum = next(index + 1 for index, check in enumerate(checks)
                          if check['id'] == 'geli-metadata-checksum-valid')
    checks[after_checksum:after_checksum] = metadata
    return recipe
