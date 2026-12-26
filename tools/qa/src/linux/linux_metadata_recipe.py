"""Freeze the native Linux encrypted file metadata and credential cases."""

from itertools import product

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.storage.storage_commands import luks_create_cipher, linux_veracrypt_create_cipher
from lurker_lab.suites.storage.tcrypt_header import TCRYPT_CIPHERS
from lurker_lab.suites.interfaces.terminal_credentials import PASSPHRASE_ENTRY


OPERATION = 'linux-luks-metadata'
VERACRYPT_OPERATION = 'linux-veracrypt-metadata'
METADATA_PROFILES = tuple(('luks', cipher, credential)
                          for cipher, credential in product(('aes', 'serpent', 'twofish'), ('passphrase', 'keyfile')))
VERACRYPT_METADATA_PROFILES = tuple(
    ('veracrypt', cipher, credential, privilege)
    for cipher, credential, privilege in product(TCRYPT_CIPHERS, ('passphrase', 'keyfile'), ('mixed', 'login-user'))
)


def linux_metadata_recipe(host, backend, cipher, credential, privilege='mixed'):
    profile = {'backend': backend, 'cipher': cipher}
    veracrypt = backend == 'veracrypt'
    if veracrypt:
        linux_veracrypt_create_cipher(profile)
    else:
        luks_create_cipher(profile)
    if (host not in LINUX or privilege not in (('mixed', 'login-user') if veracrypt else ('mixed',))
            or credential not in ('passphrase', 'keyfile')):
        raise ValueError('V09 requires its assigned Linux file and credential profile')
    names = ('installed-artifact-match', 'storage-inventory-readable', 'metadata-source-admitted',
             *(('metadata-keyfile-private',) if credential == 'keyfile' else ()),
             'metadata-create-terminal-protocol', 'metadata-create-exit',
             'metadata-ciphertext-readable' if veracrypt else 'metadata-header-matches',
             'metadata-authenticate-terminal-protocol', 'metadata-authenticate-exit',
             *(('metadata-header-matches',) if veracrypt else ()),
             'metadata-closed-source-preserved', 'installed-source-unchanged',
             'native-inventory-restored', 'cleanup-complete')
    parameters = {'metadata_profile': profile, 'credential': credential}
    if veracrypt:
        parameters['terminal_input'] = PASSPHRASE_ENTRY
    return {'schema': 1, 'key': f'{host}/V09/{backend}/btrfs/inner/file/{privilege}/cli/{credential}/{cipher}/default',
            'id': 'V09', 'host': host, 'suite': 'storage', 'operation': VERACRYPT_OPERATION if veracrypt else OPERATION,
            'artifact_kind': 'installed',
            'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')], 'fixture': 'encrypted-file',
            'privilege': privilege, 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': parameters,
            'assertions': [assertion(name, 0 if name.endswith('-exit') else True) for name in names]}
