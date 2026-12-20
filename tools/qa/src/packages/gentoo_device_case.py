"""Run D06 against the installed Gentoo candidate and its owned UFS1 loop."""

import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil

from lurker_lab.common.records import atomic_bytes, json_bytes
from lurker_lab.common.linux_kernel import ufs_boot_configuration
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.capacity import allocation_capacity
from .gentoo_device_recipe import gentoo_device_recipe
from lurker_lab.common.formats.gentoo_package import inspect_gentoo
from .gentoo_ufs_module import gentoo_ufs_write_support
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_guard import administrator_python, root_path
from lurker_lab.suites.linux.linux_install import native_action
from lurker_lab.suites.linux.linux_ufs_device_fixture import DEVICE_BASES, UFS_DEVICE_BASE, UFS_DEVICE_BYTES, administrator_ufs_device_source
from lurker_lab.suites.linux.linux_ufs_module import read_ufs_module
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions, run_payload_phase
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_inventory import capture_storage


def verify_portage_installation(case, inputs, identity, state):
    candidate = state['candidate']
    result, installed, code = native_action(case, inputs, identity, state, 'probe')
    facts = installed.get('portage') or {}
    audit = candidate.get('observation')
    if audit is None:
        audit = inspect_gentoo(candidate['path'], candidate['sha256'], candidate['files'], candidate['version'],
                               inputs.product['commit'], candidate['architecture'], candidate['glibc_floor'])
    expected = {'name': audit['metadata']['payload'], **audit['distfile']}
    atom = '=app-crypt/lurker-' + candidate['version'] + '::lurker-local'
    case.check('portage-distfile-match', code == 0 and not case.retained and result['exit'] == 0
               and installed.get('stage') == 'installed' and installed.get('initial_restored') is False
               and facts.get('atom') == atom and facts.get('distfile') == expected)
    flags = facts.get('use_flags')
    case.check('portage-use-flags-bound', isinstance(flags, list)
               and all(isinstance(flag, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_+@-]*', flag) for flag in flags)
               and flags == sorted(set(flags)))


class UfsDeviceFixture:
    def __init__(self, case, identity, owner, environment, python, *, filesystem='ufs1', luks_format='luks2',
                 ufs2_driver_sha256=None):
        self.case, self.identity, self.environment = case, identity, environment
        self.owner = load_json(json_bytes(owner))
        self.transaction = hashlib.sha256((case.plan_sha256 + '/' + case.planned['key']).encode()).hexdigest()[:32]
        self.python = python
        self.filesystem = filesystem
        self.luks_format = luks_format
        self.ufs2_driver_sha256 = ufs2_driver_sha256
        self.base = DEVICE_BASES[filesystem]
        self.claim = None
        self.state = None
        self.sequence = 0

    def mount_guard(self):
        return MountGuard(self.claim['mountpoint'], self.state['current_chain']['mount'], self.identity.uid)

    def observe(self, action, *, cleanup=False):
        self.sequence += 1
        label = 'device-' + str(self.sequence) + '-' + action
        request = {'schema': 1, 'lock': self.owner, 'transaction': self.transaction, 'action': action}
        operation = self.case.cleanup_operation if cleanup else self.case.operation
        program = administrator_ufs_device_source(filesystem=self.filesystem, luks_format=self.luks_format,
                                                  ufs2_driver_sha256=self.ufs2_driver_sha256)
        result = operation(label, [self.identity.sudo, '-n', self.python, '-I', '-S', '-B',
                                  '-c', program],
                           self.case.work, self.environment,
                           timeout_seconds=120, control_input=json_bytes(request))
        if result['status'] != 'completed' or result['exit'] != 0 or self.case.retained:
            return None
        try:
            with Path(result['log']).open('rb') as stream:
                packet = stream.read(65537)
            if len(packet) > 65536:
                raise ValueError('Owned device reply exceeds its byte limit')
            value = load_json(packet)
            claim, observed = value['claim'], value['observation']
            expected_root = self.base + '/' + self.transaction
            if (value['schema'] != 1 or value['action'] != action or 'lock' in claim
                    or claim.get('filesystem', 'ufs1') != self.filesystem
                    or claim.get('luks_format', 'luks2') != self.luks_format
                    or claim.get('ufs2_driver_sha256') != self.ufs2_driver_sha256
                    or claim['transaction'] != self.transaction or claim['mountpoint'] != expected_root + '/mnt'
                    or claim['image'] != expected_root + '/journal/image'
                    or not re.fullmatch(r'/dev/loop(?:0|[1-9][0-9]{0,6})', claim['loop']['loop'])
                    or claim['loop'] != observed['loop'] or self.claim not in (None, claim)):
                raise ValueError('Owned device reply differs from its original fixture')
        except (OSError, ValueError, KeyError, TypeError):
            return None
        self.claim = claim
        return observed


def exercise_payload(case, phase, fixture, chain, payload):
    try:
        with MountGuard(fixture.claim['mountpoint'], chain['mount'], fixture.identity.uid) as guard:
            receipt = run_payload_phase(guard, payload, phase, case.work / ('device-payload-' + phase))
    except PayloadFailure as error:
        receipt = error.receipt
    except NativeProbeTimeout as error:
        case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
        receipt = None
    except (OSError, ValueError):
        receipt = None
    case.add_evidence('payload-' + phase, receipt or {'status': 'FAIL'})
    # Consume only the proved prefix. The first missing or failed action is a failure.
    observed = (receipt or {}).get('actions', [])
    for index, action in enumerate(payload_actions(phase)):
        case.check('payload-' + phase + '-' + action, index < len(observed)
                   and observed[index]['id'] == action and observed[index]['status'] == 'PASS')
    case.check('payload-' + phase + '-source-chain-stable', fixture.observe('mounted') == chain)


def gentoo_ufs1_device(case, inputs, identity, state, archive, owner):
    if (identity.host_id != 'gentoo' or identity.system != 'Linux' or os.getuid() != identity.uid
            or os.geteuid() != identity.uid or identity.uid <= 0 or case.recipe != gentoo_device_recipe()
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('D06 requires the original Gentoo worker, recipe, package transaction and machine lock')
    if state.get('package_transaction', {}).get('kind') != 'gentoo':
        case.block('setup', {'capability': 'portage-installation-provenance',
                            'problem': 'D06 requires the native Portage record for the installed distfile and USE flags'})
    binary = installed_candidate(case, state)
    verify_portage_installation(case, inputs, identity, state)
    driver = read_ufs_module(identity)
    boot = ufs_boot_configuration()
    case.add_evidence('ufs-boot-configuration', boot)
    case.add_evidence('ufs-selected-driver', driver)
    if not driver['ready']:
        case.block('setup', {'capability': 'boot-kernel-ufs-driver', 'kernel': identity.release})
    if not driver['module'].get('srcversion') and not driver['selected_build_id']:
        case.block('setup', {'capability': 'verify-loaded-ufs-driver', 'kernel': identity.release})
    write_support = gentoo_ufs_write_support(identity.release, driver['module'], boot)
    case.add_evidence('ufs-write-support', write_support)
    if write_support['status'] == 'disabled':
        case.block('setup', {'capability': 'kernel.ufs-write-support', 'package': write_support['package']})
    case.check('ufs-driver-selected', True)
    formatter = shutil.which('makefs-freebsd', path='/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin')
    try:
        if not formatter:
            raise ValueError('formatter was not found')
        root_path(Path(formatter).resolve(strict=True))
    except (OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-ufs1-formatter', 'error': str(error)})
    if not Path('/dev/loop-control').is_char_device():
        case.block('device', {'capability': 'native-loop-control', 'available': False})
    capacity = allocation_capacity({'ufs1-device-image': (UFS_DEVICE_BASE, UFS_DEVICE_BYTES)})
    case.add_evidence('ufs1-device-capacity', capacity)
    if not capacity['ready']:
        case.block('setup', {'capability': 'ufs1-device-capacity', 'path': UFS_DEVICE_BASE})
    try:
        python = administrator_python()
    except (OSError, ValueError):
        case.block('setup', {'capability': 'native-administrator-python'})
    payload_path = prepare_storage_case_inputs(case, archive)
    payload = load_payload_inputs(str(payload_path))
    env = private_environment(case, inputs)
    _, initial = capture_storage(case, inputs, identity, env, 'storage-before')
    if initial.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    fixture = UfsDeviceFixture(case, identity, owner, env, python)
    keydir = case.work/'payload'
    keydir.mkdir(mode=0o700)
    key = str(keydir/'key')
    atomic_bytes(Path(key), secrets.token_bytes(32))
    cli = [identity.sudo, '-n', '--', binary]
    closed, mounted, first = False, None, None
    prepared, completed, retired, restored = False, False, False, False
    clean = {'clean': False}
    case.cleanup = 'unknown'
    try:
        expected_loop = (fixture.observe('prepare') or {}).get('loop')
        prepared = expected_loop is not None
        case.check('device-fixture-ready', prepared)
        loop, point = expected_loop['loop'], fixture.claim['mountpoint']
        closed = fixture.observe('closed') == {'loop': expected_loop}
        case.check('device-identity-before-create', closed)
        closed = False
        case.command('create-exit', [*cli, 'create', '--method', 'luks2', '--cipher', 'aes',
                     '--filesystem', 'ufs1', '--key-file', key, '--force', loop], case.work, env)
        profile = (fixture.observe('profile') or {}).get('profile')
        closed = profile is not None
        case.check('device-luks2-profile-match', closed and profile['sector_bytes'] == 512)
        for phase in ('write', 'append', 'verify'):
            closed = fixture.observe('closed') == {'loop': expected_loop}
            case.check('device-identity-before-open-' + phase, closed)
            closed = False
            case.command('open-' + phase + '-exit', [*cli, 'mount', '--method', 'luks2',
                         '--key-file', key, loop, point], case.work, env)
            mounted = fixture.observe('mounted')
            same = mounted is not None and mounted['profile'] == profile
            if same and first is not None:
                expected = first['ufs1'] | {'device_path': mounted['ufs1']['device_path']}
                same = mounted['ufs1'] == expected
            case.check('open-' + phase + '-mounted-chain-match', same)
            first = first or mounted
            loaded = read_ufs_module(identity, require_loaded=True)
            case.add_evidence('ufs-loaded-driver-' + phase, loaded)
            case.check('open-' + phase + '-driver-match', loaded['ready'] and
                       loaded['module']['sha256'] == driver['module']['sha256'])
            exercise_payload(case, phase, fixture, mounted, payload)
            release = [*cli, 'unmount', '--method', 'luks2', point]
            case.command('close-' + phase + '-exit', release, case.work, env)
            mounted = None
            closed = fixture.observe('closed') == {'loop': expected_loop}
            case.check('close-' + phase + '-native-resources-released', closed)
        observation = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', observation)
        case.check('installed-source-unchanged', observation['bytes_match'] and observation['admin_owned'])
        completed = True
    finally:
        if prepared and not case.retained:
            if not closed and mounted is not None and fixture.observe('mounted', cleanup=True) == mounted:
                close = case.cleanup_operation('device-unmount', [*cli, 'unmount', '--method', 'luks2', point],
                                               case.work, env)
                if close['exit'] == 0:
                    closed = fixture.observe('closed', cleanup=True) == {'loop': expected_loop}
            elif not closed:
                closed = fixture.observe('closed', cleanup=True) == {'loop': expected_loop}
            if closed and not case.retained:
                retirement = fixture.observe('retire', cleanup=True) or {}
                release = retirement.get('release') or {}
                retired = release.get('kernel_loops') == 0 and release.get('process_references') == 0
                if retired:
                    _, final = capture_storage(case, inputs, identity, env, 'storage-after-release', cleanup=True)
                    restored = final == initial
                    if restored:
                        clean = cleanup_private_trees(case)
        case.cleanup = 'clean' if retired and restored and clean['clean'] else 'retained'
        case.add_evidence('device-cleanup', {'released': retired, 'inventory_restored': restored, 'private': clean})
        if case.cleanup != 'clean' and not completed:
            case.retained.append({'kind': 'gentoo-ufs1-device', 'transaction': fixture.transaction,
                                  'operation': str(case.work), 'reason': 'protocol'})
    if completed:
        case.check('device-released', retired)
        case.check('native-inventory-restored', restored)
        case.check('cleanup-complete', clean['clean'])
