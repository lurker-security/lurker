"""Exercise the fixed native GELI profile through an installed FreeBSD CLI."""

from lurker_lab.suites.storage.storage_commands import cli_size
import os
import secrets

from lurker_lab.suites.interfaces.credential_smoke import keyfile_snapshot
from .freebsd_fixture_case import FreeBSDStorageFixture
from .freebsd_geli_profile import freebsd_geli_image_bytes
from .freebsd_geli_recipe import freebsd_geli_metadata_recipe, freebsd_geli_recipe
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_fixture_case import StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_smoke import storage_leaf_matches
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


class FreeBSDGeliProfileFixture(FreeBSDStorageFixture):
    def __init__(self, case, inputs, identity, environment, owner):
        self.profile_filesystem = case.recipe['parameters']['filesystem']
        self.keyfile = case.recipe['parameters'].get('credential') == 'keyfile'
        expected = (freebsd_geli_metadata_recipe(case.recipe['parameters']['credential']) if case.recipe['id'] == 'V09'
                    else freebsd_geli_recipe(self.profile_filesystem))
        self._initialize(case, inputs, identity, environment, owner, expected)

    def request_extra(self, action):
        if action not in {'prepare', 'inspect', 'bind-source', 'verify-closed', 'retire'}:
            raise ValueError('GELI profile inspection only permits a closed fixture')
        extra = {'profile_filesystem': self.profile_filesystem}
        if self.keyfile:
            extra['profile_credential'] = 'keyfile'
        return extra

    def validate_response(self, action, value):
        super().validate_response(action, value)
        if (value['claim'].get('profile_filesystem') != self.profile_filesystem or value['state']['next_phase'] != 0
                or value['claim'].get('profile_credential') != ('keyfile' if self.keyfile else None)):
            raise ValueError('FreeBSD fixture lost its fixed closed profile case')


def observe_fixture(case, fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                   duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                   failure_reason='timeout' if result.get('status') in {'timeout', 'observer-timeout'} else 'assertion')


def package_observation(state):
    try:
        return installed_package_unchanged(state)
    except (KeyError, OSError, TypeError, ValueError):
        return {'bytes_match': False, 'admin_owned': False}


def freebsd_geli_profile_case(case, inputs, identity, state, owner):
    case.guard()
    if identity.host_id != 'freebsd' or identity.system != 'FreeBSD' or identity.sudo != '/usr/local/bin/sudo':
        raise ValueError('GELI profile case requires its assigned native FreeBSD host and sudo')
    environment = private_environment(case, inputs)
    try:
        fixture = FreeBSDGeliProfileFixture(case, inputs, identity, environment, owner)
        sudo, _ = administrator_file(identity.sudo)
    except (OSError, ValueError):
        case.block('setup', {'capability': 'protected-os-python-and-sudo', 'problem': 'native-storage-authority-unavailable'})
    binary = installed_candidate(case, state)
    command, before = capture_storage(case, inputs, identity, environment, 'storage-before')
    if case.retained:
        case.check('storage-inventory-readable', False, argv=command['argv'], exit_value=command['exit'],
                   duration_ms=command['duration_ms'], log=command['published_log'], failure_reason='timeout')
    if before.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory', 'problem': 'native-storage-inventory-unavailable'})
    case.check('storage-inventory-readable', True)

    keyfile = case.recipe['parameters'].get('credential') == 'keyfile'
    try:
        claim = observe_fixture(case, fixture, 'prepare', 'source-parent-admitted')['claim']
        case.check('source-parent-admitted',
                   storage_leaf_matches(claim['source_parent'], claim['source_parent_identity'], identity.uid, os.getgid())
                   and claim['source'] is None)
        observation = package_observation(state)
        case.add_evidence('create-installed-source', observation)
        case.check('create-installed-source-match',
                   observation.get('bytes_match') is True and observation.get('admin_owned') is True)
        argv = [sudo, '-n', '--', binary, 'create', '--method', 'geli', '--filesystem', fixture.profile_filesystem]
        target = [claim['image'], cli_size(case.recipe['parameters']['size_gb'])]
        if keyfile:
            payload = case.work / 'payload'
            payload.mkdir(mode=0o700)
            key_path = payload / 'credential.bin'
            # A direct exclusive create avoids a second ctime update when
            # FreeBSD UFS finishes removing the temporary name after a rename.
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(b'\0\n' + secrets.token_bytes(30))
                stream.flush()
                os.fsync(stream.fileno())
            key = keyfile_snapshot(key_path)
            case.check('create-keyfile-private', key is not None)
            result = case.private_operation('create', [*argv, '--key-file', str(key_path), *target],
                                            case.work, environment, inputs, timeout_seconds=600)
        else:
            secret = secrets.token_urlsafe(32).encode('ascii')
            try:
                result = case.private_terminal_operation('create', argv + target, case.work, environment, inputs,
                                                         ['Passphrase: ', 'Confirm passphrase: '], [secret, secret],
                                                         timeout_seconds=600)
            finally:
                del secret
        case.check('create-completed', result['status'] == 'completed' and not case.retained,
                   argv=result['argv'], exit_value=result['exit'], duration_ms=result['duration_ms'],
                   log=result['published_log'],
                   failure_reason='timeout' if result['status'] in {'timeout', 'observer-timeout'} else 'assertion')
        case.check('create-private-protocol-valid', result['protocol_valid'])
        case.check('create-exit', result['exit'])
        bound = observe_fixture(case, fixture, 'bind-source', 'created-source-owned')
        source, profile = bound['claim']['source'], bound['claim']['profile']
        case.check('created-source-owned', source['uid'] == identity.uid and source['gid'] == os.getgid()
                   and source['mode'] == 0o100600 and source['links'] == 1
                   and source['bytes'] == freebsd_geli_image_bytes(fixture.profile_filesystem))
        if keyfile:
            case.check('create-keyfile-unchanged', keyfile_snapshot(key_path) == key)
            del key
        case.check('geli-sector-bytes', profile['sector_bytes'])
        case.check('geli-cipher', profile['cipher'])
        case.check('geli-key-bits', profile['key_bits'])
        case.check('geli-iterations', profile['iterations'])
        case.check('geli-metadata-checksum-valid', profile['metadata_checksum_valid'])
        if case.recipe['id'] == 'V09':
            case.check('geli-version', profile['version'])
            case.check('geli-kdf', profile['kdf'])
            case.check('geli-keyslots', profile['keyslots'])
            case.check('geli-provider-bytes', profile['provider_bytes'])
        released = bound['state']['release']
        case.check('closed-source-release', bound['state']['status'] == 'closed'
                   and released['kernel_mds'] == 0 and released['process_references'] == 0)
        installed = package_observation(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    finally:
        cleanup = cleanup_storage_smoke(case, inputs, identity, environment, None, fixture, before)
        if keyfile and cleanup['clean']:
            private = cleanup_private_trees(case, ('payload',))
            case.add_evidence('geli-keyfile-cleanup', private)
            if not private['clean']:
                cleanup['clean'] = False
                case.cleanup = 'retained'
                case.retained.append({'kind': 'geli-metadata-keyfile', 'operation': str(case.work), 'reason': 'protocol'})
    case.check('native-inventory-restored', cleanup['inventory_restored'])
    case.check('cleanup-complete', cleanup['clean'])
