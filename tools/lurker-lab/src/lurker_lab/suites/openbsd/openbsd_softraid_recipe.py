"""Freeze the assigned OpenBSD CRYPTO create profile."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.storage.storage_commands import default_storage_profile
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions


OPERATION = 'openbsd-softraid-metadata'
PROFILE = {'format': 'softraid', 'version': 6, 'member_count': 1, 'member_index': 0, 'sector_bytes': 512,
           'cipher': 'aes-xts', 'key_bits': 512, 'masking_cipher': 'aes-256-ecb', 'key_check': 'hmac-sha1',
           'kdf': 'bcrypt-pbkdf', 'salt_bytes': 128}


def openbsd_softraid_metadata_recipe():
    host = 'openbsd'
    checks = [assertion(name) for name in ('installed-artifact-match', 'storage-inventory-readable', 'source-parent-admitted')]
    checks.extend(storage_command_assertions('cli', 'create'))
    checks.extend((assertion('created-source-owned'), assertion('native-profile-match')))
    checks.extend(storage_command_assertions('cli', 'open-write'))
    checks.append(assertion('original-ffs2-authenticated'))
    checks.extend(storage_command_assertions('cli', 'close-write'))
    checks.extend(assertion(name) for name in ('original-resources-released', 'native-profile-stable',
                                              'native-inventory-restored', 'cleanup-complete'))
    return {'schema': 1, 'key': 'openbsd/V09/softraid/ufs2/inner/file/mixed/cli/passphrase/aes/default',
            'host': host, 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for(host, 'B05')], 'fixture': 'encrypted-file',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'profile': default_storage_profile(host), 'frontend': 'cli', 'filesystem_option': None,
                           'native_profile': dict(PROFILE)},
            'assertions': checks}
