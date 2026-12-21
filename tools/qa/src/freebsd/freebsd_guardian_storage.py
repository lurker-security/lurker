"""Exercise FreeBSD V01 on guardian mounts and native partition filesystems."""

from lurker_lab.suites.storage.storage_commands import cli_size, method_options
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import struct
from uuid import UUID

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.bsd.bsd_file_lifecycle import BSD_FILE_ASSERTIONS
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bsd.bsd_veracrypt_evidence import native_session_listing, owned_native_session
from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from lurker_lab.suites.bsd.bsd_veracrypt_profile import ENGINE
from lurker_lab.suites.bsd.bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.planning.execution_order import with_file_prerequisite
from .freebsd_guardian_file import close_proven, guardian_case_key, partition_assignments, partition_fixture
from .freebsd_fuse_filesystem import (FREEBSD_FUSE_FILESYSTEMS, decode_freebsd_ext4_filesystem,
                                      decode_freebsd_fuse_filesystem, decode_freebsd_hammer2_filesystem)
from .freebsd_guardian_file_admin import (CLI, FILE_SIZES, FIXTURE_ROOT, GUARDIAN, NATIVE_PARTITIONS, OBSERVER,
                                          administrator_guardian_file_source)
from .freebsd_geli_identity import freebsd_geli_identity
from .freebsd_geli_profile import read_geli_smoke_profile
from .freebsd_md_identity import freebsd_md_identity
from .freebsd_state import assigned_partition_restored, storage_restored
from .freebsd_storage_smoke import require_freebsd_filesystem_tools
from .freebsd_ufs2_identity import freebsd_ufs2_identity
from .freebsd_zfs_identity import decode_freebsd_zfs_filesystem
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.storage.mount_probe import case_mount_probe
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.common.recipes.pkg_inputs import administrator_file
from lurker_lab.suites.packages.pkg_program import administrator_python
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_HEADER_REGION
from lurker_lab.suites.storage.veracrypt_listing import expected_veracrypt_profile, veracrypt_listing


OPERATION = 'freebsd-guardian-storage'
GELI_PARTITION_OPERATION = 'freebsd-geli-partition-storage'
VERACRYPT_PARTITION_OPERATION = 'freebsd-veracrypt-partition-storage'


def freebsd_vault_route(backend, filesystem):
    if filesystem not in NATIVE_PARTITIONS:
        return 'guardian'
    return backend + '-' + ('ufs' if NATIVE_PARTITIONS[filesystem] == 'ufs' else filesystem)


def freebsd_guardian_storage_recipe(backend, filesystem, source='file'):
    native_partition = filesystem in NATIVE_PARTITIONS
    veracrypt_partition = native_partition and backend == 'veracrypt'
    if native_partition:
        if backend not in {'geli', 'veracrypt'} or source != 'device':
            raise ValueError('native storage requires an assigned partition')
        key = f'freebsd/V01/{backend}/{filesystem}/inner/device/mixed/cli/passphrase/aes/default'
        operation = VERACRYPT_PARTITION_OPERATION if veracrypt_partition else GELI_PARTITION_OPERATION
    else:
        key = guardian_case_key(backend, filesystem, source).replace('/F02/', '/V01/')
        operation = OPERATION
    route = freebsd_vault_route(backend, filesystem)
    device = source == 'device'
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable',
                                           'session-baseline-readable', 'pinned-inputs-match', 'fixture-prepared',
                                           'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('created-original-partition' if device else 'created-source-owned'),
                   assertion('create-left-no-attachment')))
    if veracrypt_partition:
        checks.append(assertion('original-headers-captured'))
    for phase in ('write', 'append', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(f'{phase}-original-{route}-mount')))
        if phase == 'write':
            checks.append(assertion('native-encryption-profile-match'))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if phase == 'verify':
            checks.extend(assertion(name) for name in BSD_FILE_ASSERTIONS)
        checks.extend(assertion(phase + suffix) for suffix in ('-volume-before-close', f'-{route}-close-proven', '-released'))
    if veracrypt_partition:
        checks.append(assertion('original-headers-preserved'))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'cleanup-complete'))
    recipe = {'schema': 1, 'key': key, 'id': 'V01', 'host': 'freebsd', 'suite': 'storage',
            'operation': operation,
            'artifact_kind': 'installed', 'timeout_seconds': 2700, 'requires': [key_for('freebsd', 'B05')],
            'fixture': 'assigned-gpt-partition' if device else 'private-files',
            'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'inputs': storage_sources(),
                           **({'assigned_partition': True, 'native_virtual_disk': True} if device else {})}, 'assertions': checks}
    return with_file_prerequisite(recipe)


def freebsd_partition_storage_binding(packet, source, target, filesystem, partition, *, backend):
    value = dict(packet)
    veracrypt = backend == 'veracrypt'
    if veracrypt:
        provider = Path(value['provider'])
        backing = value.pop('md_backing')
        listing = veracrypt_listing(0, value.pop('engine').encode('utf-8'), profile_source=str(source), allow_empty_mount=True)
        if (len(listing) != 1 or listing[0]['source'] != str(source) or listing[0].get('device') != str(provider)
                or backing['uid'] != 0 or backing['bytes'] != partition['length_bytes'] - 2 * VERACRYPT_HEADER_REGION):
            raise ValueError('native VeraCrypt mapping does not bind the original partition and extent')
        geom = freebsd_md_identity(value.pop('geom'), provider.name, backing)
        encryption = {'md': geom, 'veracrypt_profile': listing[0]['profile']}
    else:
        geom = freebsd_geli_identity(value.pop('geom'), source.name, partition['length_bytes'], partition=True,
                                     encrypted_sector_bytes=4096)
        encryption = {'geli': geom}
    facts = value.pop('filesystem_facts')
    mount_type, mount_source = NATIVE_PARTITIONS[filesystem], value['mount_source']
    if (value['provider'] != geom['path'] or value['mountpoint'] != target or value['native_filesystem'] != mount_type
            or (filesystem != 'zfs' and mount_source != geom['path'] + ('@DATA' if filesystem == 'hammer2' else ''))):
        raise ValueError('native filesystem does not bind the original partition session and mount')
    if mount_type == 'ufs':
        inner = freebsd_ufs2_identity(facts['superblock'], geom['bytes'], filesystem=filesystem, partition=True, veracrypt=veracrypt)
        if inner['mount_id'] != 'fsid:' + value['native_fsid']:
            raise ValueError('native UFS superblock does not match the original mount ID')
    elif filesystem == 'ext4':
        inner = decode_freebsd_ext4_filesystem(bytes.fromhex(facts['header']), geom['bytes'], geom['sector_bytes'])
    elif filesystem == 'hammer2':
        inner = decode_freebsd_hammer2_filesystem(bytes.fromhex(facts['header']), geom['bytes'], facts.__getitem__)
    elif filesystem == 'zfs':
        inner = decode_freebsd_zfs_filesystem(mount_source, geom['bytes'], geom['path'], **facts)
    else:
        inner = decode_freebsd_fuse_filesystem(bytes.fromhex(facts['header']), filesystem, geom['bytes'], geom['sector_bytes'])
    return value | encryption | {'inner': inner, 'provider_bytes': geom['bytes'], 'filesystem': filesystem, 'readonly': False}


class FreeBSDVaultStorage:
    def __init__(self, case, inputs, identity, state, archive, owner, assignments):
        self.case, self.inputs, self.identity, self.state, self.owner = case, inputs, identity, state, owner
        self.archive = Path(archive)
        self.backend = case.recipe['parameters']['backend']
        self.filesystem = case.recipe['parameters']['filesystem']
        self.native_partition = self.filesystem in NATIVE_PARTITIONS
        self.veracrypt_partition = self.native_partition and self.backend == 'veracrypt'
        self.route = freebsd_vault_route(self.backend, self.filesystem)
        if installed_candidate(case, state) != CLI:
            raise ValueError('FreeBSD vault storage requires the installed CLI')
        try:
            self.sudo = [administrator_file(identity.sudo)[0], '-n', '--']
            self.admin = administrator_python()
            digest = None if self.native_partition else administrator_file(GUARDIAN)[1]
            if self.veracrypt_partition:
                administrator_file(ENGINE, state['installed']['files'][str(ENGINE).lstrip('/')]['sha256'])
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-freebsd-geli-tools' if self.native_partition else 'native-freebsd-guardian-tools'})
        if self.native_partition:
            require_freebsd_filesystem_tools(case, self.filesystem)
        self.environment = private_environment(case, inputs)
        transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        root = Path(FIXTURE_ROOT) / transaction
        self.point = root / 'scratch/plain/mount'
        self.mountpoint = str(self.point)
        self.source = root / 'scratch/work/vault.img'
        self.observer = root / Path(OBSERVER).name
        self.partition_claim = root / 'partition-claim.json'
        self.request = {'owner': owner, 'transaction': transaction, 'backend': self.backend, 'filesystem': self.filesystem,
                        'product_commit': inputs.product['commit'], 'tools': str(inputs.tools_archive), 'tools_sha256': inputs.tools_sha256,
                        'cli_sha256': state['installed']['files'][CLI.lstrip('/')]['sha256'], 'guardian_sha256': digest,
                        'pdf': str(self.archive / 'fixtures' / storage_sources()['bitcoin.pdf']['sha256'])}
        if assignments is not None:
            self.request['assignments'] = assignments
        self.original = self.binding = self.partition = None
        self.no_fixture = False

    def operation(self, label, argv, *, data=None, cleanup=False):
        call = self.case.cleanup_operation if cleanup else self.case.operation
        result = call(label, argv, self.case.work, self.environment, timeout_seconds=90, control_input=data)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError(f'FreeBSD vault storage command did not complete: {label}')
        return bounded_regular_file(result['log'], 65536)

    def fixture(self, action, *, cleanup=False):
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', administrator_guardian_file_source()]
        return load_json(self.operation(action, argv, data=json_bytes(self.request | {'action': action}), cleanup=cleanup))

    def observer_argv(self, action, *, auto_mount=False):
        observer, _ = administrator_file(self.observer)
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', observer, '--action', action, '--source', str(self.source),
                '--target', self.mountpoint, '--backend', self.backend, '--filesystem', self.filesystem]
        if self.partition is not None:
            argv.extend(['--partition-claim', str(self.partition_claim)])
        if auto_mount:
            argv.append('--auto-mount')
        return argv

    def observe(self, label, action='observe', *, cleanup=False):
        value = load_json(self.operation(label, self.observer_argv(action), cleanup=cleanup))
        if not self.native_partition:
            return value
        return freebsd_partition_storage_binding(value, self.source, self.mountpoint, self.filesystem,
                                                self.partition, backend=self.backend)

    def headers(self, label):
        digests = load_json(self.operation(label, self.observer_argv('headers')))
        if (set(digests) != {'primary', 'backup'} or any(not re.fullmatch(r'[a-f0-9]{64}', value) for value in digests.values())
                or digests['primary'] == digests['backup']):
            raise ValueError('native VeraCrypt partition header digests are incomplete or ambiguous')
        return digests

    def terminal(self, label, action, backend, args, secret):
        if self.partition is None:
            argv = [*self.sudo, CLI, action, *method_options(backend), *map(str, args)]
        else:
            argv = self.observer_argv(action, auto_mount=backend == 'auto')
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def inventory(self, label, *, cleanup=False):
        return capture_storage(self.case, self.inputs, self.identity, self.environment, label, cleanup=cleanup)[1]

    def sessions(self, label, *, cleanup=False):
        return native_session_listing(self.operation(label, [CLI, 'session', '--json', '--color=never'], cleanup=cleanup))

    def released(self, label, *, cleanup=False):
        current = self.inventory(label + '-inventory', cleanup=cleanup)
        restored = storage_restored(self.before, current) or (
            self.partition is not None and assigned_partition_restored(self.before, current, self.partition))
        return restored and self.sessions(label + '-sessions', cleanup=cleanup) == self.baseline

    def original_source_matches(self):
        info = self.source.lstat()
        if self.partition is None:
            return storage_source_record(info) == self.original
        return (stat.S_ISCHR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and {'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev} == self.partition['source_identity'])

    def encryption_profile_matches(self, provider):
        if self.veracrypt_partition:
            profile = self.binding['veracrypt_profile']
            matches = profile == expected_veracrypt_profile('aes')
        elif self.native_partition:
            profile = self.binding['geli']
            matches = profile['path'] == provider
        elif self.backend == 'geli' and self.partition is not None:
            geom, _ = administrator_file('/sbin/geom')
            packet = self.operation('guardian-encryption-profile', [*self.sudo, geom, 'eli', 'list', self.source.name + '.eli'])
            profile = freebsd_geli_identity(packet.decode('utf-8', 'strict'), self.source.name,
                                            self.partition['length_bytes'], partition=True)
            matches = profile['path'] == provider
        elif self.backend == 'geli':
            descriptor = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                if storage_source_record(os.fstat(descriptor)) != self.original:
                    raise ValueError('GELI metadata requires the original private source')
                profile = read_geli_smoke_profile(descriptor, sector_size=512, expected_bytes=self.original['bytes'])
            finally:
                os.close(descriptor)
            matches = profile['metadata_checksum_valid'] is True
        else:
            digest = self.state['installed']['files'][str(ENGINE).lstrip('/')]['sha256']
            engine, _ = administrator_file(ENGINE, digest)
            packet = self.operation('guardian-encryption-profile', [*self.sudo, engine, '--text', '--list', '--verbose',
                                                                    '--non-interactive'])
            rows = veracrypt_listing(0, packet, profile_source=str(self.source), allow_empty_mount=True)
            [row] = [value for value in rows if value['source'] == str(self.source)]
            profile = row['profile']
            matches = row['device'] == provider and profile == expected_veracrypt_profile('aes')
        self.case.add_evidence(f'{self.route}-encryption-profile', profile)
        return matches

    def close(self, label, *, cleanup=False):
        binding, self.binding = self.binding, None
        proof = self.observe(label, 'unmount', cleanup=cleanup)
        self.case.add_evidence(label, proof)
        if self.native_partition:
            released = {'partition': self.partition}
            if self.veracrypt_partition:
                released['device_flush_protocol'] = 1
            return json_bytes(proof) == json_bytes(binding | released)
        flush = 1 if self.backend == 'veracrypt' else None
        return (close_proven(proof, self.request, self.identity.uid) and proof['session'] == binding['session']
                and proof['terminal']['provider'][2] == binding['provider_bytes']
                and struct.pack('=II', *(word & 0xFFFFFFFF for word in proof['terminal']['native_fsid'])).hex() == binding['native_fsid']
                and (self.partition is None or proof.get('partition') == self.partition
                     and json_bytes(proof.get('device_flush_protocol')) == json_bytes(flush)))

    def cleanup(self):
        if self.case.retained:
            return False
        if not self.released('guardian-storage-final', cleanup=True):
            if (self.binding is None or self.observe('guardian-storage-recover', cleanup=True) != self.binding
                    or not self.close('guardian-storage-recover-close', cleanup=True)
                    or not self.released('guardian-storage-recovered', cleanup=True)):
                return False
        return self.no_fixture or self.fixture('retire-storage', cleanup=True) == {'status': 'removed', 'removed': True}

    def run(self):
        case = self.case
        self.before = self.inventory('storage-before')
        if self.before.get('valid') is not True and not case.retained:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('native-inventory-readable', self.before.get('valid') is True)
        self.baseline = self.sessions('storage-sessions-before')
        case.check('session-baseline-readable', True)
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, self.archive)))
        _, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', administrator_guardian_file_source()]
        private = self.request.get('assignments') == []
        with partition_fixture(case, self.inputs, self.identity, self.environment, self.request, argv):
            if private:
                self.before = self.inventory('storage-with-private-partition')
                if self.before.get('valid') is not True:
                    raise ValueError('FreeBSD cannot verify the new disk inventory')
            self.run_storage(payloads)
        if self.no_fixture and case.cleanup == 'clean':
            case.block('device', {'capability': 'assigned-idle-gpt-partition'})
        case.check('cleanup-complete', case.cleanup == 'clean')

    def run_storage(self, payloads):
        case = self.case
        case.cleanup = 'unknown'
        try:
            self.exercise(payloads)
        finally:
            try:
                clean = self.cleanup()
            except (OSError, ValueError, TypeError, KeyError) as error:
                case.add_evidence('guardian-storage-cleanup-error', {'error_type': type(error).__name__})
                clean = False
            case.cleanup = 'clean' if clean else 'retained'
            if not clean and not case.retained:
                case.retained.append({'kind': 'freebsd-guardian-fixture', 'transaction': self.request['transaction'],
                                      'reason': 'protocol'})

    def exercise(self, payloads):
        case, size = self.case, FILE_SIZES.get(self.filesystem)
        fixture = self.fixture('prepare-storage')
        created_assertion = 'created-source-owned'
        expected = {'status': 'prepared', 'source': str(self.source), 'mountpoint': self.mountpoint}
        if 'assignments' in self.request:
            if fixture == {'status': 'blocked', 'probe': 'no-matching-idle-gpt-partition'}:
                self.no_fixture = True
                return
            partition = fixture['partition']
            source = Path(partition['source'])
            self.partition, self.source = partition, source
            expected.update(source=str(source), partition=partition)
            source_bytes = partition['length_bytes']
            created_assertion = 'created-original-partition'
        else:
            source_bytes = int(float(size) * 1024**3)
        case.check('fixture-prepared', fixture == expected and (self.partition is None or self.original_source_matches()))
        secret = secrets.token_urlsafe(24).encode('ascii')
        cipher = ['--cipher', 'aes'] if self.backend == 'veracrypt' else []
        self.terminal('create', 'create', self.backend, [*cipher, '--filesystem', self.filesystem, self.source, cli_size(size)], secret)
        if self.partition is None:
            self.original = storage_source_record(self.source.lstat())
            created = (self.original['uid'] == self.identity.uid and self.original['gid'] == os.getgid()
                       and self.original['mode'] == 0o100600 and self.original['links'] == 1 and self.original['bytes'] == source_bytes)
        else:
            checked = self.fixture('verify-storage-partition')
            created = checked == {'status': 'verified', 'partition': self.partition} and self.original_source_matches()
        case.check(created_assertion, created)
        case.check('create-left-no-attachment', self.released('created'))
        if self.veracrypt_partition:
            headers = self.headers('created-veracrypt-headers')
            case.add_evidence('created-header-digests', headers)
            case.check('original-headers-captured', True)
        filesystem_id = None
        provider_pattern = r'/dev/md[0-9]+'
        if self.backend == 'geli':
            provider_pattern = provider_pattern + r'\.eli' if self.partition is None else re.escape(str(self.source) + '.eli')
        provider_bytes = source_bytes - (512 if self.backend == 'geli' else 2 * VERACRYPT_HEADER_REGION)
        if self.native_partition and self.backend == 'geli':
            provider_bytes = provider_bytes // 4096 * 4096
        for phase in ('write', 'append', 'verify'):
            self.terminal(phase, 'mount', self.backend if phase == 'write' or self.backend == 'veracrypt' else 'auto', [self.source, self.point], secret)
            binding, mount = self.observe(phase + '-guardian'), self.probe.read_mount(self.mountpoint)
            if self.native_partition:
                identifier = binding['inner']
                original_binding = mount['root']['device'] == binding['mount_device']
                mount_source, mount_type = binding['mount_source'], NATIVE_PARTITIONS[self.filesystem]
            else:
                identifier = UUID(binding['filesystem_uuid'])
                original_binding = (str(identifier) == binding['filesystem_uuid'] and identifier.int > 0
                                    and binding['component_sha256'] == self.request['guardian_sha256'])
                mount_source, mount_type = binding['provider'], 'fusefs'
            case.add_evidence(phase + '-guardian-mount', {'binding': binding, 'mount': mount})
            admitted = (original_binding and filesystem_id in (None, identifier) and binding['filesystem'] == self.filesystem
                        and re.fullmatch(provider_pattern, binding['provider']) is not None
                        and binding['provider_bytes'] == provider_bytes
                        and mount['source'] == mount_source and mount['mount_id'] == 'fsid:' + binding['native_fsid']
                        and mount['mountpoint'] == binding['mountpoint'] == self.mountpoint
                        and mount['filesystem'] == binding['native_filesystem'] == mount_type
                        and mount['readonly'] is binding['readonly'] is False
                        and mount['root']['uid'] == self.identity.uid and mount['root']['gid'] == os.getgid()
                        and mount['root']['mode'] == 0o40700 and self.original_source_matches())
            if admitted:
                self.binding = binding
            case.check(f'{phase}-original-{self.route}-mount', admitted and owned_native_session(
                self.baseline, self.sessions(phase + '-sessions'), self.source, self.mountpoint))
            filesystem_id = identifier
            if phase == 'write':
                case.check('native-encryption-profile-match', self.encryption_profile_matches(binding['provider']))
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, f'{self.route}-namespace', inner_filesystem=self.filesystem)
            elif phase == 'verify':
                modes = (0o100600, 0o100700) if self.filesystem in FREEBSD_FUSE_FILESYSTEMS else (0o100600,)
                verify_bsd_vault_access(self, mount, payloads, file_modes=modes, trusted_parent=not self.native_partition)
            case.check(phase + '-volume-before-close', self.observe(phase + '-preclose') == binding
                       and self.probe.read_mount(self.mountpoint) == mount)
            case.check(f'{phase}-{self.route}-close-proven', self.close(phase + '-close'))
            case.check(phase + '-released', self.released(phase + '-closed') and self.original_source_matches())
        if self.veracrypt_partition:
            final_headers = self.headers('final-veracrypt-headers')
            case.add_evidence('final-header-digests', final_headers)
            case.check('original-headers-preserved', final_headers == headers)
        package = installed_package_unchanged(self.state)
        case.add_evidence('guardian-installed-final', package)
        case.check('installed-source-unchanged', package.get('bytes_match') is True and package.get('admin_owned') is True)


def freebsd_guardian_storage_case(case, inputs, identity, state, archive, owner, assignments=None):
    settings = case.recipe['parameters']
    device = settings.get('assigned_partition') is True
    expected = freebsd_guardian_storage_recipe(settings['backend'], settings['filesystem'], 'device' if device else 'file')
    if identity.host_id != 'freebsd' or inputs.tools_archive is None:
        raise ValueError('FreeBSD vault storage requires its frozen tools and assigned host')
    admit_bsd_veracrypt_case(case, identity, owner, expected)
    devices = partition_assignments(case, assignments or ()) if device else None
    FreeBSDVaultStorage(case, inputs, identity, state, archive, owner, devices).run()
