"""Verify the authenticated profile of the private native BSD VeraCrypt engine."""

from pathlib import Path
import secrets

from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from .bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from .bsd_veracrypt_refusal import BSDVeraCryptRefusal
from .catalog import assertion, key_for
from .credential_smoke import keyfile_snapshot
from .file_objects import identity as file_identity
from .pkg_inputs import administrator_file
from .storage_keyfile_regression import prepare_binary_keyfiles
from .storage_source_digest import veracrypt_header_digests
from .veracrypt_listing import VERACRYPT_CIPHERS, VERACRYPT_CREDENTIALS, expected_veracrypt_profile, veracrypt_listing


OPERATION = 'bsd-veracrypt-profile'
HOSTS = {'freebsd', 'openbsd'}
ENGINE = Path('/usr/local/libexec/lurker/backends/lurker-veracrypt-bsd')


def bsd_veracrypt_profile_recipe(host, cipher, credential):
    if host not in HOSTS or cipher not in VERACRYPT_CIPHERS or credential not in VERACRYPT_CREDENTIALS:
        raise ValueError('Native BSD VeraCrypt needs an admitted host, cipher, and credential')
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable')]
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-private'))
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned'),
                   assertion('create-left-no-attachment'), assertion('open-terminal-protocol'), assertion('open-exit', 0),
                   assertion('native-ufs2-identified'), assertion('native-encryption-profile-match'),
                   assertion('volume-before-close'), assertion('close-exit', 0), assertion('detached'),
                   assertion('original-headers-preserved')))
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-unchanged'))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'{host}/V09/veracrypt/ufs2/inner/file/mixed/cli/{credential}/{cipher}/default',
            'host': host, 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'cipher': cipher, 'credential': credential, 'native_profile': expected_veracrypt_profile(cipher)},
            'assertions': checks}


class BSDVeraCryptProfile(BSDVeraCryptRefusal):
    def __init__(self, case, inputs, identity, state, owner):
        super().__init__(case, inputs, identity, state, owner)
        self.engine_sha256 = state['installed']['files'][str(ENGINE).lstrip('/')]['sha256']

    def header_digests(self):
        record = file_identity(self.source.lstat())
        if self.source_record() != self.original or (record['device'], record['inode']) != (
                self.original['device'], self.original['inode']):
            raise ValueError('Native BSD VeraCrypt header inspection requires its original private image')
        return veracrypt_header_digests(self.source, record)

    def native_profile(self):
        engine, _ = administrator_file(ENGINE, self.engine_sha256)
        packet = self.native('open-native-profile', [*self.sudo, engine, '--text', '--list', '--verbose', '--non-interactive'])
        rows = veracrypt_listing(0, packet, profile_source=str(self.source), allow_empty_mount=True)
        [row] = [item for item in rows if item['source'] == str(self.source)]
        source = self.volume['source']
        providers = {source}
        if self.identity.system == 'OpenBSD':
            providers.add(source.removesuffix('a') + 'c')
        if row.get('device') not in providers:
            raise ValueError('Native VeraCrypt listing does not identify the original mounted provider')
        return row.get('profile', {})

    def exercise(self):
        case, parameters = self.case, self.case.recipe['parameters']
        keyfile = parameters['credential'] == 'keyfile'
        create = ['--cipher', parameters['cipher'], self.source, '0.5']
        if keyfile:
            paths, initial = prepare_binary_keyfiles(case, negative=False)
            created = self.keyfile_command('create', 'create', (paths['original.bin'], initial['original.bin']), cipher=parameters['cipher'])
        else:
            self.source.parent.mkdir(mode=0o700)
            secret = secrets.token_urlsafe(24).encode('ascii')
            created = self.terminal('create', 'create', create, secret)
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        before = self.header_digests()
        if keyfile:
            opened = self.keyfile_command('open', 'open-write', (paths['clone.bin'], initial['clone.bin']))
        else:
            opened = self.terminal('open', 'mount', [self.source, self.mountpoint], secret)
        case.check('open-exit', opened['exit'])
        self.volume = self.observe('open-mounted')
        filesystem = native_veracrypt_filesystem(self, 'open-filesystem', self.volume)
        case.add_evidence('open-native-filesystem', filesystem)
        case.check('native-ufs2-identified', filesystem['filesystem'] == 'ufs2')
        profile = self.native_profile()
        case.add_evidence('native-encryption-profile', profile)
        case.check('native-encryption-profile-match', profile == parameters['native_profile'])
        case.check('volume-before-close', self.observe('before-close') == self.volume)
        case.command('close-exit', self.close_argv(), case.work, self.environment)
        case.check('detached', self.released('closed'))
        self.volume = None
        after = self.header_digests()
        case.add_evidence('original-headers', {'before': before, 'after': after})
        case.check('original-headers-preserved', before == after)
        if keyfile:
            case.check('binary-keyfiles-unchanged', {name: keyfile_snapshot(path) for name, path in paths.items()} == initial)


def bsd_veracrypt_profile_case(case, inputs, identity, state, owner):
    parameters = case.recipe['parameters']
    expected = bsd_veracrypt_profile_recipe(identity.host_id, parameters['cipher'], parameters['credential'])
    admit_bsd_veracrypt_case(case, identity, owner, expected)
    BSDVeraCryptProfile(case, inputs, identity, state, owner).run()
