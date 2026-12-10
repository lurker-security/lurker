"""Inspect the installed Mac VeraCrypt engine's authenticated file profile."""

import hashlib
import os
from pathlib import Path

from .catalog import assertion, key_for
from .credential_smoke import keyfile_snapshot
from .file_objects import identity as file_identity
from .macos_image_case import admit_image_case, image_identity
from .macos_keyfile_case import MacVeraCryptKeyfile
from .storage_keyfile_regression import prepare_binary_keyfiles


OPERATION = 'macos-veracrypt-profile'
CIPHERS = {'aes': 'AES', 'serpent': 'Serpent', 'twofish': 'Twofish'}
CREDENTIALS = ('passphrase', 'keyfile')
FILE_BYTES = 512 * 1024**2
HEADER_REGION = 128 * 1024


def macos_veracrypt_profile_recipe(cipher, credential):
    if cipher not in CIPHERS or credential not in CREDENTIALS:
        raise ValueError('Mac VeraCrypt needs an admitted cipher and credential')
    native = {'type': 'Normal', 'cipher': CIPHERS[cipher], 'primary-key-size': '256 bits', 'xts-key-size': '256 bits',
              'block-size': '128 bits', 'mode': 'XTS', 'kdf': 'HMAC-SHA-512', 'format-version': '2', 'backup-header': 'Yes'}
    checks = [assertion(label) for label in ('installed-artifact-match', 'native-inventory-readable', 'engine-baseline-readable')]
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-private'))
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('private-vault-created'),
                   assertion('create-left-no-attachment'), assertion('open-terminal-protocol'), assertion('open-exit', 0),
                   assertion('native-exfat-identified'), assertion('native-encryption-profile-match'),
                   assertion('volume-before-close'), assertion('close-exit', 0), assertion('detached'),
                   assertion('original-headers-preserved')))
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-unchanged'))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'macos/V09/veracrypt/exfat/inner/file/login-user/cli/{credential}/{cipher}/default',
            'host': 'macos', 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 900, 'requires': [key_for('macos', 'B05')], 'fixture': 'private-files',
            'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'cipher': cipher, 'credential': credential, 'volume_encrypted': False, 'native_profile': native},
            'assertions': checks}


class MacVeraCryptProfile(MacVeraCryptKeyfile):
    def header_digests(self):
        original = file_identity(self.source.lstat())
        if not self.source_unchanged() or original['bytes'] != FILE_BYTES:
            raise ValueError('VeraCrypt header check requires the original 512 MiB image')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        descriptor = os.open(self.source, flags)
        try:
            if file_identity(os.fstat(descriptor)) != original:
                raise ValueError('VeraCrypt image changed before the bounded header read')
            parts = {'primary': os.pread(descriptor, HEADER_REGION, 0),
                     'backup': os.pread(descriptor, HEADER_REGION, FILE_BYTES - HEADER_REGION)}
            if (any(len(part) != HEADER_REGION for part in parts.values()) or file_identity(os.fstat(descriptor)) != original
                    or file_identity(self.source.lstat()) != original):
                raise ValueError('VeraCrypt header regions changed during their read')
            return {name: hashlib.sha256(value).hexdigest() for name, value in parts.items()}
        finally:
            os.close(descriptor)

    def exercise(self, secret):
        case, parameters = self.case, self.case.recipe['parameters']
        self.baseline = self.listing('engine-before')
        case.check('engine-baseline-readable', not any(row['source'] == str(self.source)
                                                        or row.get('mount') == self.mountpoint for row in self.baseline))
        keyfile = parameters['credential'] == 'keyfile'
        create = ['--cipher', parameters['cipher'], '--filesystem', 'exfat', str(self.source), '0.5']
        if keyfile:
            paths, initial = prepare_binary_keyfiles(case, negative=False)
            self.keyfile_command('create', 'create', create, (paths['original.bin'], initial['original.bin']))
        else:
            self.terminal('create', 'create', create, secret)
        self.source_identity = image_identity(self.source, os.getuid())
        case.check('private-vault-created', self.source.stat().st_size == FILE_BYTES)
        case.check('create-left-no-attachment', self.detached('after-create'))
        before = self.header_digests()
        Path(self.mountpoint).mkdir(mode=0o700)
        mount = [str(self.source), self.mountpoint]
        if keyfile:
            self.keyfile_command('open', 'open-verify', mount, (paths['clone.bin'], initial['clone.bin']))
        else:
            self.terminal('open', 'mount', mount, secret)
        self.volume = self.observe('open-mounted')
        case.add_evidence('native-exfat-volume', self.volume)
        case.check('native-exfat-identified', True)
        listing = self.listing('open-profile', profile_source=str(self.source))
        [owned] = [row for row in listing if row['source'] == str(self.source) and row.get('mount') == self.mountpoint]
        profile = owned.get('profile', {})
        case.add_evidence('native-encryption-profile', profile)
        case.check('native-encryption-profile-match', profile == parameters['native_profile'])
        self.close('close', 'volume-before-close')
        case.check('detached', self.detached('after-close'))
        self.volume = None
        after = self.header_digests()
        case.add_evidence('original-headers', {'before': before, 'after': after})
        case.check('original-headers-preserved', before == after)
        if keyfile:
            case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in paths.items()} == initial)


def macos_veracrypt_profile_case(case, inputs, identity, state):
    parameters = case.recipe['parameters']
    expected = macos_veracrypt_profile_recipe(parameters['cipher'], parameters['credential'])
    admit_image_case(case, identity, expected)
    MacVeraCryptProfile(case, inputs, state).run()
