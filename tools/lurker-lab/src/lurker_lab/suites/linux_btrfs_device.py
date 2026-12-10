"""Exercise installed LUKS2 and Btrfs on a disposable Linux block device."""

import os
from pathlib import Path
import secrets

from .age_passphrase import terminal_check
from .capacity import allocation_capacity
from .catalog import LINUX, assertion, key_for
from .gentoo_device_case import UfsDeviceFixture, exercise_payload
from .installed import installed_candidate, private_environment
from .installed_helper import installed_package_unchanged
from .linux_btrfs_features import observe_btrfs_features
from .linux_guard import administrator_python
from .linux_ufs_device_fixture import BTRFS_DEVICE_BASE, UFS_DEVICE_BYTES
from .mounted_namespace import NAMESPACE_ACTIONS, run_namespace_phase
from .mounted_payload import PayloadFailure, payload_actions
from .native_probe import NativeProbeTimeout
from .opensuse_ufs2_access import unrelated_account, verify_reopened_access
from .payload_inputs import load_payload_inputs
from .payload_spec import storage_sources
from .private_cleanup import cleanup_private_trees
from .storage_case_inputs import prepare_storage_case_inputs, require_sqlite_runtime
from .storage_inventory import capture_storage
from .storage_smoke import storage_default_backend_matches


OPERATION = 'linux-btrfs-device'
PHASES = ('write', 'append', 'verify')


def btrfs_device_recipe(host):
    if host not in LINUX:
        raise ValueError('LUKS2/Btrfs device storage requires native Linux')
    steps = [assertion(name) for name in (
        'installed-artifact-match', 'sqlite-runtime-ready', 'pinned-inputs-match', 'storage-inventory-readable',
        'device-fixture-ready', 'device-identity-before-create', 'create-terminal-protocol',
    )]
    steps += [assertion('create-exit', 0), assertion('device-luks2-profile-match')]
    for phase in PHASES:
        steps += [assertion('device-identity-before-open-' + phase),
                  assertion('open-' + phase + '-terminal-protocol'),
                  assertion('open-' + phase + '-exit', 0), assertion('open-' + phase + '-mounted-chain-match')]
        steps += [assertion('payload-' + phase + '-' + action) for action in payload_actions(phase)]
        steps.append(assertion('payload-' + phase + '-source-chain-stable'))
        if phase == 'write':
            steps += [assertion('namespace-' + action) for action in NAMESPACE_ACTIONS]
            steps.append(assertion('namespace-source-chain-stable'))
        if phase == 'verify':
            steps += [assertion(name) for name in ('reopened-btrfs-owner-access', 'reopened-btrfs-unrelated-access-denied',
                                                   'btrfs-feature-observations-recorded')]
        steps += [assertion('close-' + phase + '-exit', 0), assertion('close-' + phase + '-native-resources-released')]
    steps += [assertion(name) for name in ('installed-source-unchanged', 'device-released',
                                           'native-inventory-restored', 'cleanup-complete')]
    return {
        'schema': 1, 'key': f'{host}/V01/luks/btrfs/inner/device/mixed/cli/passphrase/aes/default',
        'id': 'V01', 'host': host, 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
        'timeout_seconds': 7200, 'requires': [key_for(host, 'B05')], 'fixture': 'owned-loop',
        'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-device',
        'parameters': {'profile': {'backend': 'luks', 'filesystem': 'btrfs', 'source': 'device',
                                    'cipher': 'aes', 'fixture_bytes': UFS_DEVICE_BYTES, 'physical_device_credit': False},
                       'inputs': storage_sources()},
        'assertions': steps,
    }


def exercise_namespace(case, fixture, chain, payload):
    try:
        with fixture.mount_guard() as guard:
            receipt = run_namespace_phase(guard, payload, 'write', case.work / 'btrfs-device-namespace')
    except PayloadFailure as error:
        receipt = error.receipt
    except NativeProbeTimeout as error:
        case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
        receipt = None
    except (OSError, ValueError) as error:
        receipt = {'status': 'FAIL', 'error_type': type(error).__name__, 'errno': getattr(error, 'errno', None)}
    case.add_evidence('device-namespace', receipt or {'status': 'FAIL'})
    observed = (receipt or {}).get('actions', [])
    for index, action in enumerate(NAMESPACE_ACTIONS):
        case.check('namespace-' + action, index < len(observed)
                   and observed[index]['id'] == action and observed[index]['status'] == 'PASS')
    case.check('namespace-source-chain-stable', fixture.observe('mounted') == chain)


def exercise_access(case, fixture, chain, account):
    verify_reopened_access(case, fixture, account, filesystem='btrfs')
    try:
        with fixture.mount_guard() as guard:
            features = observe_btrfs_features(guard, chain['btrfs'], account.pw_uid)
    except (OSError, ValueError) as error:
        features = {'error_type': type(error).__name__, 'errno': getattr(error, 'errno', None)}
    case.add_evidence('btrfs-filesystem-features', features)
    case.check('btrfs-feature-observations-recorded', features.keys() == {'journal', 'copy-on-write', 'acl'})


def linux_btrfs_device(case, inputs, identity, state, archive, owner):
    if (identity.system != 'Linux' or os.getuid() != identity.uid or os.geteuid() != identity.uid or identity.uid <= 0
            or case.recipe != btrfs_device_recipe(identity.host_id)
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('Btrfs device storage requires its original native login, recipe and host lock')
    binary = installed_candidate(case, state)
    if not Path('/dev/loop-control').is_char_device():
        case.block('device', {'capability': 'native-loop-control', 'available': False})
    capacity = allocation_capacity({'btrfs-device-image': (BTRFS_DEVICE_BASE, UFS_DEVICE_BYTES)})
    case.add_evidence('btrfs-device-capacity', capacity)
    if not capacity['ready']:
        case.block('setup', {'capability': 'btrfs-device-capacity', 'path': BTRFS_DEVICE_BASE})
    try:
        python, account = administrator_python(), unrelated_account()
    except (KeyError, OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-btrfs-device-caller-access', 'error': str(error)})
    environment = private_environment(case, inputs)
    require_sqlite_runtime(case, inputs, environment)
    payload = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
    _, initial = capture_storage(case, inputs, identity, environment, 'storage-before')
    if initial.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    fixture = UfsDeviceFixture(case, identity, owner, environment, python, filesystem='btrfs')
    cli = [identity.sudo, '-n', '--', binary]
    secret = secrets.token_urlsafe(32).encode('ascii')

    def terminal(label, command, prompts):
        result = case.private_terminal_operation(label, [*cli, *command], case.work, environment, inputs,
                                                 prompts, [secret] * len(prompts), timeout_seconds=900)
        terminal_check(case, label + '-terminal-protocol', result)
        case.check(label + '-exit', result['exit'])

    expected_loop = profile = mounted = first_fs = None
    retired = restored = completed = False
    clean = {'clean': False}
    case.cleanup = 'unknown'
    try:
        prepared = fixture.observe('prepare')
        expected_loop = (prepared or {}).get('loop')
        case.check('device-fixture-ready', expected_loop is not None)
        loop, point = expected_loop['loop'], fixture.claim['mountpoint']
        closed = {'loop': expected_loop}
        passphrase_prompt = f'Enter passphrase for {loop}:'
        release = [*cli, 'unmount', '--type', 'luks', point]
        case.check('device-identity-before-create', fixture.observe('closed') == closed)
        terminal('create', ['create', '--type', 'luks', '--cipher', 'aes', '--filesystem', 'btrfs', '--force', loop],
                 [passphrase_prompt, 'Verify passphrase:', passphrase_prompt])
        profile = (fixture.observe('profile') or {}).get('profile')
        case.check('device-luks2-profile-match', storage_default_backend_matches(profile))
        for index, phase in enumerate(PHASES):
            case.check('device-identity-before-open-' + phase, fixture.observe('closed') == closed)
            backend = 'luks' if phase == 'write' else 'auto'
            terminal('open-' + phase, ['mount', '--type', backend, loop, point], [passphrase_prompt])
            mounted = fixture.observe('mounted')
            current_fs = {name: value for name, value in (mounted or {}).get('btrfs', {}).items() if name != 'device_path'}
            case.check('open-' + phase + '-mounted-chain-match', mounted is not None and mounted['profile'] == profile
                       and bool(current_fs) and first_fs in (None, current_fs))
            first_fs = current_fs
            fixture.state = {'status': 'open', 'next_phase': index, 'current_chain': mounted}
            exercise_payload(case, phase, fixture, mounted, payload)
            if phase == 'write':
                exercise_namespace(case, fixture, mounted, payload)
            if phase == 'verify':
                exercise_access(case, fixture, mounted, account)
            case.command('close-' + phase + '-exit', release, case.work, environment)
            case.check('close-' + phase + '-native-resources-released', fixture.observe('closed') == closed)
            mounted = None
        observation = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', observation)
        case.check('installed-source-unchanged', observation['bytes_match'] and observation['admin_owned'])
        completed = True
    finally:
        if expected_loop is not None and not case.retained:
            is_closed = fixture.observe('closed', cleanup=True) == closed
            if not is_closed and mounted is not None and not case.retained and fixture.observe('mounted', cleanup=True) == mounted:
                result = case.cleanup_operation('device-unmount', release, case.work, environment)
                if result['exit'] == 0:
                    is_closed = fixture.observe('closed', cleanup=True) == closed
            if is_closed and not case.retained:
                retirement = (fixture.observe('retire', cleanup=True) or {}).get('release', {})
                retired = retirement.get('kernel_loops') == retirement.get('process_references') == 0
                if retired:
                    _, final = capture_storage(case, inputs, identity, environment, 'storage-after-release', cleanup=True)
                    restored = final == initial
                    if restored:
                        clean = cleanup_private_trees(case)
        case.cleanup = 'clean' if retired and restored and clean['clean'] else 'retained'
        case.add_evidence('device-cleanup', {'released': retired, 'inventory_restored': restored, 'private': clean})
        if case.cleanup != 'clean' and not completed:
            case.retained.append({'kind': OPERATION, 'transaction': fixture.transaction,
                                  'operation': str(case.work), 'reason': 'protocol'})
    if completed:
        case.check('device-released', retired)
        case.check('native-inventory-restored', restored)
        case.check('cleanup-complete', clean['clean'])
