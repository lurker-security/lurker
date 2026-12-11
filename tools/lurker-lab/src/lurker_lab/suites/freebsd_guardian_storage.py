"""Exercise the full V01 workload on a FreeBSD file vault with a native guardian."""

import hashlib
import os
from pathlib import Path
import re
import secrets
import struct
from uuid import UUID

from lurker_lab.common.records import json_bytes
from .age_passphrase import terminal_check
from .bsd_file_lifecycle import BSD_FILE_ASSERTIONS
from .bsd_reader_admin import bounded_regular_file
from .bsd_veracrypt_evidence import native_session_listing, owned_native_session
from .bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from .bsd_veracrypt_profile import ENGINE
from .bsd_vault_workload import verify_bsd_vault_access, verify_bsd_vault_namespace, verify_bsd_vault_payload
from .bundles import load_json
from .catalog import assertion, key_for
from .freebsd_guardian_file import close_proven, guardian_case_key
from .freebsd_guardian_file_admin import (CLI, FILE_SIZES, FIXTURE_ROOT, GUARDIAN, OBSERVER,
                                          administrator_guardian_file_source)
from .freebsd_geli_profile import read_geli_smoke_profile
from .freebsd_state import storage_restored
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .linux_loop_identity import storage_source_record
from .mount_probe import case_mount_probe
from .mounted_namespace import NAMESPACE_ACTIONS
from .mounted_payload import payload_actions
from .payload_inputs import load_payload_inputs
from .payload_spec import storage_sources
from .pkg_inputs import administrator_file
from .pkg_program import administrator_python
from .storage_case_inputs import prepare_storage_case_inputs
from .storage_inventory import capture_storage
from .veracrypt_listing import expected_veracrypt_profile, veracrypt_listing


OPERATION = 'freebsd-guardian-storage'


def freebsd_guardian_storage_recipe(backend, filesystem):
    key = guardian_case_key(backend, filesystem, 'file').replace('/F02/', '/V01/')
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable',
                                           'session-baseline-readable', 'pinned-inputs-match', 'fixture-prepared',
                                           'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('created-source-owned'),
                   assertion('create-left-no-attachment')))
    for phase in ('write', 'append', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-guardian-mount')))
        if phase == 'write':
            checks.append(assertion('native-encryption-profile-match'))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if phase == 'verify':
            checks.extend(assertion(name) for name in BSD_FILE_ASSERTIONS)
        checks.extend(assertion(phase + suffix) for suffix in ('-volume-before-close', '-guardian-close-proven', '-released'))
    checks.extend(assertion(name) for name in ('installed-source-unchanged', 'cleanup-complete'))
    return {'schema': 1, 'key': key, 'id': 'V01', 'host': 'freebsd', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 2700, 'requires': [key_for('freebsd', 'B05')],
            'fixture': 'private-files', 'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': backend, 'filesystem': filesystem, 'inputs': storage_sources()}, 'assertions': checks}


class FreeBSDGuardianStorage:
    def __init__(self, case, inputs, identity, state, archive, owner):
        self.case, self.inputs, self.identity, self.state, self.owner = case, inputs, identity, state, owner
        self.archive = Path(archive)
        self.backend = case.recipe['parameters']['backend']
        self.filesystem = case.recipe['parameters']['filesystem']
        if installed_candidate(case, state) != CLI:
            raise ValueError('FreeBSD guardian storage requires the installed CLI')
        try:
            self.sudo = [administrator_file(identity.sudo)[0], '-n', '--']
            self.admin = administrator_python()
            _, digest = administrator_file(GUARDIAN)
        except (OSError, ValueError):
            case.block('setup', {'capability': 'native-freebsd-guardian-tools'})
        self.environment = private_environment(case, inputs)
        transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        root = Path(FIXTURE_ROOT) / transaction
        self.point = root / 'scratch/plain/mount'
        self.mountpoint = str(self.point)
        self.source = root / 'scratch/work/vault.img'
        self.observer = root / Path(OBSERVER).name
        self.request = {'owner': owner, 'transaction': transaction, 'backend': self.backend, 'filesystem': self.filesystem,
                        'product_commit': inputs.product['commit'], 'tools': str(inputs.tools_archive), 'tools_sha256': inputs.tools_sha256,
                        'cli_sha256': state['installed']['files'][CLI.lstrip('/')]['sha256'], 'guardian_sha256': digest,
                        'pdf': str(self.archive / 'fixtures' / storage_sources()['bitcoin.pdf']['sha256'])}
        self.original = self.binding = None

    def operation(self, label, argv, *, data=None, cleanup=False):
        call = self.case.cleanup_operation if cleanup else self.case.operation
        result = call(label, argv, self.case.work, self.environment, timeout_seconds=90, control_input=data)
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            raise ValueError('FreeBSD guardian storage command did not complete')
        return bounded_regular_file(result['log'], 65536)

    def fixture(self, action, *, cleanup=False):
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', '-c', administrator_guardian_file_source()]
        return load_json(self.operation(action, argv, data=json_bytes(self.request | {'action': action}), cleanup=cleanup))

    def observe(self, label, action='observe', *, cleanup=False):
        observer, _ = administrator_file(self.observer)
        argv = [*self.sudo, self.admin, '-I', '-S', '-B', observer, '--action', action, '--source', str(self.source),
                '--target', self.mountpoint, '--backend', self.backend, '--filesystem', self.filesystem]
        return load_json(self.operation(label, argv, cleanup=cleanup))

    def terminal(self, label, action, backend, args, secret):
        argv = [*self.sudo, CLI, action, '--type', backend, *map(str, args)]
        prompts = ['Passphrase: ', 'Confirm passphrase: '] if action == 'create' else ['Passphrase: ']
        result = self.case.private_terminal_operation(label, argv, self.case.work, self.environment, self.inputs,
                                                      prompts, [secret] * len(prompts), timeout_seconds=300)
        terminal_check(self.case, label + '-terminal-protocol', result)
        self.case.check(label + '-exit', result['exit'])

    def inventory(self, label, *, cleanup=False):
        return capture_storage(self.case, self.inputs, self.identity, self.environment, label, cleanup=cleanup)[1]

    def sessions(self, label, *, cleanup=False):
        return native_session_listing(self.operation(label, [*self.sudo, CLI, 'list', '--color=never'], cleanup=cleanup))

    def released(self, label, *, cleanup=False):
        return (storage_restored(self.before, self.inventory(label + '-inventory', cleanup=cleanup))
                and self.sessions(label + '-sessions', cleanup=cleanup) == self.baseline)

    def encryption_profile_matches(self, provider):
        if self.backend == 'geli':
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
        self.case.add_evidence('guardian-encryption-profile', profile)
        return matches

    def close(self, label, *, cleanup=False):
        binding, self.binding = self.binding, None
        proof = self.observe(label, 'unmount', cleanup=cleanup)
        self.case.add_evidence(label, proof)
        return (close_proven(proof, self.request, self.identity.uid) and proof['session'] == binding['session']
                and struct.pack('=II', *(word & 0xFFFFFFFF for word in proof['terminal']['native_fsid'])).hex() == binding['native_fsid'])

    def cleanup(self):
        if self.case.retained:
            return False
        if not self.released('guardian-storage-final', cleanup=True):
            if (self.binding is None or self.observe('guardian-storage-recover', cleanup=True) != self.binding
                    or not self.close('guardian-storage-recover-close', cleanup=True)
                    or not self.released('guardian-storage-recovered', cleanup=True)):
                return False
        return self.fixture('retire-storage', cleanup=True) == {'status': 'removed', 'removed': True}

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
        case.check('cleanup-complete', clean)

    def exercise(self, payloads):
        case, size = self.case, FILE_SIZES[self.filesystem]
        fixture = self.fixture('prepare-storage')
        case.check('fixture-prepared', fixture == {'status': 'prepared', 'source': str(self.source), 'mountpoint': self.mountpoint})
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.terminal('create', 'create', self.backend, ['--cipher', 'aes', '--filesystem', self.filesystem, self.source, size], secret)
        self.original = storage_source_record(self.source.lstat())
        case.check('created-source-owned', self.original['uid'] == self.identity.uid and self.original['gid'] == os.getgid()
                   and self.original['mode'] == 0o100600 and self.original['links'] == 1
                   and self.original['bytes'] == int(float(size) * 1024**3))
        case.check('create-left-no-attachment', self.released('created'))
        filesystem_id = None
        for phase in ('write', 'append', 'verify'):
            self.terminal(phase, 'mount', self.backend if phase == 'write' else 'auto', [self.source, self.point], secret)
            binding, mount = self.observe(phase + '-guardian'), self.probe.read_mount(self.mountpoint)
            identifier = UUID(binding['filesystem_uuid'])
            case.add_evidence(phase + '-guardian-mount', {'binding': binding, 'mount': mount})
            provider_pattern = r'/dev/md[0-9]+' + (r'\.eli' if self.backend == 'geli' else '')
            admitted = (str(identifier) == binding['filesystem_uuid'] and identifier.int > 0
                        and filesystem_id in (None, identifier) and binding['filesystem'] == self.filesystem
                        and binding['component_sha256'] == self.request['guardian_sha256']
                        and re.fullmatch(provider_pattern, binding['provider']) is not None
                        and mount['source'] == binding['provider'] and mount['mount_id'] == 'fsid:' + binding['native_fsid']
                        and mount['mountpoint'] == binding['mountpoint'] == self.mountpoint
                        and mount['filesystem'] == binding['native_filesystem'] == 'fusefs'
                        and mount['readonly'] is binding['readonly'] is False
                        and mount['root']['uid'] == self.identity.uid and mount['root']['gid'] == os.getgid()
                        and mount['root']['mode'] == 0o40700 and storage_source_record(self.source.lstat()) == self.original)
            if admitted:
                self.binding = binding
            case.check(phase + '-original-guardian-mount', admitted and owned_native_session(
                self.baseline, self.sessions(phase + '-sessions'), self.source, self.mountpoint))
            filesystem_id = identifier
            if phase == 'write':
                case.check('native-encryption-profile-match', self.encryption_profile_matches(binding['provider']))
            verify_bsd_vault_payload(self, phase, mount, payloads)
            if phase == 'write':
                verify_bsd_vault_namespace(self, mount, payloads, 'guardian-namespace')
            elif phase == 'verify':
                verify_bsd_vault_access(self, mount, payloads)
            case.check(phase + '-volume-before-close', self.observe(phase + '-preclose') == binding
                       and self.probe.read_mount(self.mountpoint) == mount)
            case.check(phase + '-guardian-close-proven', self.close(phase + '-close'))
            case.check(phase + '-released', self.released(phase + '-closed')
                       and storage_source_record(self.source.lstat()) == self.original)
        package = installed_package_unchanged(self.state)
        case.add_evidence('guardian-installed-final', package)
        case.check('installed-source-unchanged', package.get('bytes_match') is True and package.get('admin_owned') is True)


def freebsd_guardian_storage_case(case, inputs, identity, state, archive, owner):
    expected = freebsd_guardian_storage_recipe(case.recipe['parameters']['backend'], case.recipe['parameters']['filesystem'])
    if identity.host_id != 'freebsd' or inputs.tools_archive is None:
        raise ValueError('FreeBSD guardian storage requires its frozen tools and assigned host')
    admit_bsd_veracrypt_case(case, identity, owner, expected)
    FreeBSDGuardianStorage(case, inputs, identity, state, archive, owner).run()
