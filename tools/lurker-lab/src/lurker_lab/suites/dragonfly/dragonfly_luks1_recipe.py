"""Freeze the DragonFly LUKS1 create profiles for the original UFS1 file."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from .dragonfly_storage_fixture import DRAGONFLY_LUKS1_CIPHERS
from lurker_lab.suites.storage.storage_commands import default_storage_profile
from lurker_lab.suites.storage.storage_recipe import storage_command_assertions


OPERATION = 'dragonfly-luks1-profile'
CREDENTIALS = ('passphrase', 'keyfile')


def dragonfly_luks1_profile_recipe(cipher, credential):
    if cipher not in DRAGONFLY_LUKS1_CIPHERS or credential not in CREDENTIALS:
        raise ValueError('DragonFly LUKS1 needs one assigned cipher and credential')
    host = 'dragonflybsd'
    profile = default_storage_profile(host) | {'cipher': cipher, 'credential': credential}
    if credential == 'keyfile':
        profile['cli_prompt_policy'] = 'no-prompt'
    native = {'format': 'luks1', 'cipher': f'{cipher}-xts-plain64', 'key_bits': 512, 'sector_bytes': 512,
              'keyslots': 1, 'kdf': 'pbkdf2', 'kdf_hash': 'sha256'}
    checks = [assertion(name) for name in ('installed-artifact-match', 'storage-inventory-readable', 'source-parent-admitted')]
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-private'))
    checks.extend(storage_command_assertions('cli', 'create'))
    checks.append(assertion('created-source-owned'))
    checks.extend(assertion('luks1-' + name.replace('_', '-'), native[name]) for name in sorted(native))
    checks.append(assertion('luks1-pbkdf2-iterations-recorded'))
    checks.extend(storage_command_assertions('cli', 'open-write'))
    checks.append(assertion('original-ufs1-authenticated'))
    checks.extend(storage_command_assertions('cli', 'close-write'))
    checks.append(assertion('original-resources-released'))
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-unchanged'))
    checks.extend(assertion(name) for name in ('native-inventory-restored', 'cleanup-complete'))
    return {'schema': 1, 'key': f'{host}/V09/luks1/ufs1/inner/file/mixed/cli/{credential}/{cipher}/default',
            'host': host, 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for(host, 'B05')], 'fixture': 'encrypted-file',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'profile': profile, 'frontend': 'cli', 'filesystem_option': None, 'native_profile': native,
                           'create_profile': {'backend': 'luks1', 'cipher': cipher}},
            'assertions': checks}
