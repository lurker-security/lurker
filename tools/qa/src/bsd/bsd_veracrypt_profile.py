"""Verify the authenticated profile of the private native BSD VeraCrypt engine."""

from pathlib import Path
import secrets

from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from .bsd_veracrypt_keyfile import ROUTES, admit_bsd_veracrypt_case
from .bsd_veracrypt_refusal import BSDVeraCryptRefusal
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from lurker_lab.suites.dragonfly.dragonfly_veracrypt_header import ITERATIONS, keyfile_header_credential, native_header_library, native_header_profiles
from lurker_lab.suites.file_crypto.file_objects import identity as file_identity
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.storage.storage_keyfile_regression import prepare_binary_keyfiles
from lurker_lab.suites.storage.storage_source_digest import read_veracrypt_header_regions, veracrypt_header_digests
from lurker_lab.suites.storage.tcrypt_header import expected_tcrypt_header
from lurker_lab.suites.storage.veracrypt_listing import VERACRYPT_CIPHERS, VERACRYPT_CREDENTIALS, expected_veracrypt_profile, veracrypt_listing


OPERATION = 'bsd-veracrypt-profile'
HOSTS = frozenset(ROUTES)
ENGINE = Path('/usr/local/libexec/lurker/backends/lurker-veracrypt-bsd')


def bsd_veracrypt_profile_recipe(host, cipher, credential):
    if host not in HOSTS or cipher not in VERACRYPT_CIPHERS or credential not in VERACRYPT_CREDENTIALS:
        raise ValueError('Native BSD VeraCrypt needs an admitted host, cipher, and credential')
    _, filesystem = ROUTES[host]
    profile = (expected_tcrypt_header(cipher) | {'iterations': ITERATIONS} if host == 'dragonflybsd'
               else expected_veracrypt_profile(cipher))
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable')]
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-private'))
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned'),
                   assertion('create-left-no-attachment'), assertion('open-terminal-protocol'), assertion('open-exit', 0),
                   assertion(f'native-{filesystem}-identified'), assertion('native-encryption-profile-match'),
                   assertion('volume-before-close'), assertion('close-exit', 0), assertion('detached'),
                   assertion('original-headers-preserved')))
    if credential == 'keyfile':
        checks.append(assertion('binary-keyfiles-unchanged'))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'{host}/V09/veracrypt/{filesystem}/inner/file/mixed/cli/{credential}/{cipher}/default',
            'host': host, 'id': 'V09', 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
            'timeout_seconds': 1200, 'requires': [key_for(host, 'B05')], 'fixture': 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'cipher': cipher, 'credential': credential, 'native_profile': profile},
            'assertions': checks}


class BSDVeraCryptProfile(BSDVeraCryptRefusal):
    def __init__(self, case, inputs, identity, state, owner, *, after_reboot=False):
        super().__init__(case, inputs, identity, state, owner, after_reboot=after_reboot)
        if identity.system == 'DragonFly':
            try:
                self.header_library = native_header_library()
            except (OSError, ValueError):
                case.block('setup', {'capability': 'dragonfly.libgcrypt-xts'})
        else:
            self.engine_sha256 = state['installed']['files'][str(ENGINE).lstrip('/')]['sha256']

    def header_identity(self):
        record = file_identity(self.source.lstat())
        if self.source_record() != self.original or (record['device'], record['inode']) != (
                self.original['device'], self.original['inode']):
            raise ValueError('Native BSD VeraCrypt header inspection requires its original private image')
        return record

    def header_digests(self):
        return veracrypt_header_digests(self.source, self.header_identity())

    def engine_volume(self, label, *, cleanup=False, include_auxiliary=False):
        engine, _ = administrator_file(ENGINE, self.engine_sha256)
        packet = self.native(label, [*self.sudo, engine, '--text', '--list', '--verbose', '--non-interactive'], cleanup=cleanup)
        rows = veracrypt_listing(0, packet, profile_source=str(self.source), allow_empty_mount=True,
                                 include_auxiliary=include_auxiliary)
        [row] = [item for item in rows if item['source'] == str(self.source)]
        return row

    def native_profile(self, label='open-native-profile', *, provider=None):
        row = self.engine_volume(label)
        source = self.volume['source']
        providers = {source} if provider is None else {provider}
        if self.identity.system == 'FreeBSD' and provider is None:
            providers.add(source.removesuffix('@DATA'))
        elif self.identity.system == 'OpenBSD':
            providers.add(source.removesuffix('a') + 'c')
        if row.get('device') not in providers:
            raise ValueError('Native VeraCrypt listing does not identify the original mounted provider')
        return row.get('profile', {})

    def exercise(self):
        case, parameters = self.case, self.case.recipe['parameters']
        keyfile = parameters['credential'] == 'keyfile'
        create = ['--cipher', parameters['cipher'], self.source, '--size=512MiB']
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
        expected_filesystem = ROUTES[self.identity.host_id][1]
        case.check(f'native-{expected_filesystem}-identified', filesystem['filesystem'] == expected_filesystem)
        expected_profile = parameters['native_profile']
        if self.identity.system == 'DragonFly':
            credential = keyfile_header_credential(initial['clone.bin'][1]) if keyfile else secret
            regions = read_veracrypt_header_regions(self.source, self.header_identity())
            profile = native_header_profiles(regions, parameters['cipher'], credential, self.header_library)
            profile_matches = profile['profiles'] == {'primary': expected_profile, 'backup': expected_profile}
        else:
            profile = self.native_profile()
            profile_matches = profile == expected_profile
        case.add_evidence('native-encryption-profile', profile)
        case.check('native-encryption-profile-match', profile_matches)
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
