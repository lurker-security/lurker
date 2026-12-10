"""Verify the DragonFly VeraCrypt profile and original payload through explicit and Auto opens."""

import os
import secrets
from uuid import UUID

from lurker_lab.common.records import json_bytes
from .bsd_veracrypt_filesystem import native_veracrypt_filesystem
from .bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from .bsd_veracrypt_profile import BSDVeraCryptProfile, bsd_veracrypt_profile_recipe
from .bundles import load_json
from .catalog import assertion
from .dragonfly_mount import administrator_dragonfly_mount_source
from .dragonfly_veracrypt_header import native_header_profiles
from .installed_helper import installed_package_unchanged
from .mounted_identity import MountGuard
from .mounted_namespace import NAMESPACE_ACTIONS, run_namespace_phase
from .mounted_payload import PayloadFailure, payload_actions, run_payload_phase
from .mount_probe import case_mount_probe
from .native_probe import NativeProbeTimeout
from .payload_inputs import load_payload_inputs
from .payload_spec import storage_sources
from .pkg_program import administrator_python
from .storage_case_inputs import prepare_storage_case_inputs
from .storage_source_digest import read_veracrypt_header_regions


def dragonfly_veracrypt_lifecycle_recipe(identifier='Y01'):
    if identifier not in {'Y01', 'Y02'}:
        raise ValueError('VeraCrypt HAMMER2 file requires its assigned DragonFly case')
    recipe = bsd_veracrypt_profile_recipe('dragonflybsd', 'aes', 'passphrase')
    recipe.update(id=identifier, key=recipe['key'].replace('/V09/', f'/{identifier}/'), suite='platform', timeout_seconds=2400)
    recipe['parameters']['inputs'] = storage_sources()
    checks = [assertion(name) for name in ('installed-artifact-match', 'native-inventory-readable', 'session-baseline-readable',
                                         'pinned-inputs-match', 'create-terminal-protocol')]
    checks.extend((assertion('create-exit', 0), assertion('created-source-owned'), assertion('create-left-no-attachment'),
                   assertion('native-encryption-profile-match')))
    for phase in ('write', 'append', 'verify'):
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-hammer2-mount')))
        if identifier == 'Y02':
            checks.append(assertion(phase + '-hammer2-data-cluster-stable'))
        checks.extend(assertion(f'payload-{phase}-{action}') for action in payload_actions(phase))
        if identifier == 'Y02' and phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-released')))
    checks.extend(assertion(name) for name in ('original-headers-preserved', 'installed-source-unchanged', 'cleanup-complete'))
    recipe['assertions'] = checks
    return recipe


class DragonFlyVeraCryptLifecycle(BSDVeraCryptProfile):
    def read_mount_as_administrator(self, path):
        if path != self.mountpoint:
            raise ValueError('HAMMER2 statfs requires the original VeraCrypt mountpoint')
        self.mount_observations += 1
        argv = [*self.sudo, self.python, '-I', '-S', '-B', '-c', administrator_dragonfly_mount_source(veracrypt=True)]
        request = {'schema': 1, 'lock': self.owner, 'path': path}
        result = self.native(f'veracrypt-mount-statfs-{self.mount_observations}', argv, control_input=json_bytes(request))
        return load_json(result)

    def verify_payload(self, phase, mount, payloads):
        case = self.case
        try:
            with MountGuard(self.mountpoint, mount, self.identity.uid, self.probe) as guard:
                receipt = run_payload_phase(guard, payloads, phase, case.work / ('mounted-' + phase))
        except PayloadFailure as error:
            receipt = error.receipt
        except NativeProbeTimeout as error:
            case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
            case.check(f'payload-{phase}-pinned-inputs', False, failure_reason='timeout')
        case.add_evidence('payload-' + phase, receipt)
        for index, action in enumerate(payload_actions(phase)):
            entries = receipt['actions']
            case.check(f'payload-{phase}-{action}', index < len(entries)
                       and entries[index]['id'] == action and entries[index]['status'] == 'PASS')

    def verify_namespace(self, mount, payloads):
        case = self.case
        try:
            with MountGuard(self.mountpoint, mount, self.identity.uid, self.probe) as guard:
                receipt = run_namespace_phase(guard, payloads, 'write', case.work / 'hammer2-namespace')
        except PayloadFailure as error:
            receipt = error.receipt
        except NativeProbeTimeout as error:
            case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
            case.check('namespace-' + NAMESPACE_ACTIONS[0], False, failure_reason='timeout')
        case.add_evidence('hammer2-namespace', receipt)
        entries = receipt['actions']
        for index, action in enumerate(NAMESPACE_ACTIONS):
            case.check('namespace-' + action, index < len(entries) and entries[index]['id'] == action
                       and entries[index]['status'] == 'PASS')

    def hammer2_cluster(self, phase):
        raw = self.native(phase + '-hammer2-clid', [*self.sudo, '/sbin/hammer2', '-s', self.mountpoint, 'pfs-clid', 'DATA'])
        value = raw.decode('ascii').strip()
        identifier = UUID(value)
        if str(identifier) != value or identifier.int == 0:
            raise ValueError('HAMMER2 DATA requires a canonical cluster identity')
        return value

    def exercise(self):
        case = self.case
        payloads = load_payload_inputs(str(prepare_storage_case_inputs(case, self.archive)))
        _, self.probe = case_mount_probe(case, self.inputs.tools['cc'], self.environment)
        self.probe.dragonfly_authority = self.read_mount_as_administrator
        self.mount_observations = 0
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.source.parent.mkdir(mode=0o700)
        created = self.terminal('create', 'create', ['--cipher', 'aes', self.source, '0.5'], secret)
        case.check('create-exit', created['exit'])
        self.original = self.source_record()
        case.check('created-source-owned', True)
        case.check('create-left-no-attachment', self.released('created'))
        header_digests = self.header_digests()
        regions = read_veracrypt_header_regions(self.source, self.header_identity())
        profiles = native_header_profiles(regions, 'aes', secret, self.header_library)
        case.add_evidence('native-encryption-profile', profiles)
        expected = case.recipe['parameters']['native_profile']
        case.check('native-encryption-profile-match', profiles['profiles'] == {'primary': expected, 'backup': expected})
        namespace = case.recipe['id'] == 'Y02'
        original_fs = original_cluster = None
        for phase in ('write', 'append', 'verify'):
            backend = 'veracrypt' if phase == 'write' else 'auto'
            opened = self.terminal(phase, 'mount', [self.source, self.mountpoint], secret, backend=backend)
            case.check(phase + '-exit', opened['exit'])
            self.volume = self.observe(phase + '-mounted')
            filesystem = native_veracrypt_filesystem(self, phase + '-filesystem', self.volume)
            mount = self.probe.read_mount(self.mountpoint)
            case.add_evidence(phase + '-native-filesystem', {'filesystem': filesystem, 'mount': mount, 'selection': backend})
            case.check(phase + '-original-hammer2-mount', filesystem['filesystem'] == mount['filesystem'] == 'hammer2'
                       and mount['source'].removesuffix('@DATA') == self.volume['source'].removesuffix('@DATA')
                       and mount['root']['uid'] == self.identity.uid and mount['root']['gid'] == os.getgid()
                       and mount['root']['mode'] == 0o40700 and mount['readonly'] is False and original_fs in (None, filesystem))
            original_fs = filesystem
            if namespace:
                cluster = self.hammer2_cluster(phase)
                case.add_evidence(phase + '-hammer2-data', {'cluster_uuid': cluster, 'filesystem_uuid': filesystem['id']})
                case.check(phase + '-hammer2-data-cluster-stable', mount['source'].endswith('@DATA')
                           and original_cluster in (None, cluster) and self.probe.read_mount(self.mountpoint) == mount)
                original_cluster = cluster
            self.verify_payload(phase, mount, payloads)
            if namespace and phase == 'write':
                self.verify_namespace(mount, payloads)
            case.check(phase + '-volume-before-close', self.observe(phase + '-before-close') == self.volume
                       and self.probe.read_mount(self.mountpoint) == mount)
            case.command(phase + '-close-exit', self.close_argv(), case.work, self.environment)
            case.check(phase + '-released', self.released(phase + '-closed'))
            self.volume = None
        case.check('original-headers-preserved', self.header_digests() == header_digests)
        installed = installed_package_unchanged(self.package)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])


def dragonfly_veracrypt_lifecycle_case(case, inputs, identity, state, archive, owner):
    admit_bsd_veracrypt_case(case, identity, owner, dragonfly_veracrypt_lifecycle_recipe(case.recipe['id']))
    try:
        python = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    lifecycle = DragonFlyVeraCryptLifecycle(case, inputs, identity, state, owner)
    lifecycle.archive, lifecycle.package, lifecycle.python = archive, state, python
    lifecycle.run()
