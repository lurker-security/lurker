"""Exercise installed encryption and the inner filesystem on an owned Linux loop."""

import os
from pathlib import Path
import secrets
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.planning.capacity import allocation_capacity
from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.packages.gentoo_device_case import UfsDeviceFixture, exercise_payload
from lurker_lab.suites.packages.installed import installed_candidate, private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_block_file_recipe import require_apfs_formatter, require_exfat_formatter, require_hammer2_formatter
from .linux_btrfs_features import (observe_apfs_features, observe_btrfs_features, observe_exfat_features, observe_ext4_features, observe_hammer2_features,
                                   observe_ntfs_features, observe_ufs1_features, observe_ufs2_features,
                                   observe_xfs_features, observe_zfs_features)
from .linux_guard import administrator_python
from .linux_ntfs_case import require_native_ntfs
from .linux_ufs_device_fixture import DEVICE_BASES, UFS_DEVICE_BYTES
from .linux_ufs_module import admit_corrected_ufs2_driver, admit_writable_ufs1, read_ufs_formatter, read_ufs_module
from .linux_zfs_identity import require_zfs_tools
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions
from lurker_lab.common.checks.native_probe import NativeProbeTimeout
from .opensuse_ufs2_access import unrelated_account, verify_reopened_access
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.interfaces.private_cleanup import cleanup_private_trees
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs, require_sqlite_runtime
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_smoke import storage_default_backend_matches


OPERATION = 'linux-luks-device'
PHASES = ('write', 'append', 'verify')
FORMATS = {'luks': 'luks2', 'luks1': 'luks1', 'veracrypt': 'tcrypt'}
OBSERVE_FEATURES = {'btrfs': observe_btrfs_features, 'ext4': observe_ext4_features, 'xfs': observe_xfs_features,
                    'exfat': observe_exfat_features, 'ntfs': observe_ntfs_features, 'ufs1': observe_ufs1_features,
                    'ufs2': observe_ufs2_features, 'hammer2': observe_hammer2_features, 'zfs': observe_zfs_features,
                    'apfs': observe_apfs_features}


def luks_device_recipe(host, filesystem, *, backend='luks'):
    if host not in LINUX or filesystem not in OBSERVE_FEATURES or backend not in FORMATS:
        raise ValueError('Encrypted device storage requires an assigned native Linux filesystem and backend')
    luks_format = FORMATS[backend]
    steps = [assertion('installed-artifact-match')]
    if filesystem == 'ntfs':
        steps.append(assertion('native-ntfs-ready'))
    if filesystem == 'ufs1':
        steps += [assertion('ufs-module-selected'), assertion('ufs-formatter-ready')]
    if filesystem == 'ufs2':
        steps += [assertion('corrected-ufs2-driver-match'), assertion('ufs-formatter-ready')]
    if filesystem == 'hammer2':
        steps.append(assertion('hammer2-formatter-ready'))
    if filesystem == 'zfs':
        steps.append(assertion('native-openzfs-tools-ready'))
    if filesystem == 'apfs':
        steps.append(assertion('apfs-formatter-ready'))
    steps += [assertion(name) for name in (
        'sqlite-runtime-ready', 'pinned-inputs-match', 'storage-inventory-readable',
        'device-fixture-ready', 'device-identity-before-create', 'create-terminal-protocol',
    )]
    steps += [assertion('create-exit', 0), assertion(f'device-{luks_format}-profile-match')]
    for phase in PHASES:
        steps += [assertion('device-identity-before-open-' + phase),
                  assertion('open-' + phase + '-terminal-protocol'),
                  assertion('open-' + phase + '-exit', 0), assertion('open-' + phase + '-mounted-chain-match')]
        if filesystem == 'ufs1':
            steps.append(assertion('open-' + phase + '-ufs-driver-match'))
        steps += [assertion('payload-' + phase + '-' + action) for action in payload_actions(phase)]
        steps.append(assertion('payload-' + phase + '-source-chain-stable'))
        if phase == 'write':
            steps += [assertion('namespace-' + action) for action in NAMESPACE_ACTIONS]
            steps.append(assertion('namespace-source-chain-stable'))
        if phase == 'verify' or filesystem == 'ntfs':
            stage = phase if filesystem == 'ntfs' else 'reopened'
            steps += [assertion(f'{stage}-{filesystem}-owner-access'),
                      assertion(f'{stage}-{filesystem}-unrelated-access-denied')]
        if phase == 'verify':
            steps.append(assertion(f'{filesystem}-feature-observations-recorded'))
        steps += [assertion('close-' + phase + '-exit', 0), assertion('close-' + phase + '-native-resources-released')]
    steps += [assertion(name) for name in ('installed-source-unchanged', 'device-released',
                                           'native-inventory-restored', 'cleanup-complete')]
    parameters = {'profile': {'backend': backend, 'filesystem': filesystem, 'source': 'device',
                              'cipher': 'aes', 'fixture_bytes': UFS_DEVICE_BYTES, 'physical_device_credit': False},
                  'inputs': storage_sources()}
    if luks_format == 'tcrypt':
        parameters['private_diagnostics'] = {'create': {
            'invalid-private-creator-library-manifest': 'Invalid private creator library manifest; reinstall the complete Lurker package.',
        }}
    file_case = f'{host}/V01/{backend}/{filesystem}/inner/file/mixed/cli/passphrase/aes/default'
    return {
        'schema': 1, 'key': f'{host}/V01/{backend}/{filesystem}/inner/device/mixed/cli/passphrase/aes/default',
        'id': 'V01', 'host': host, 'suite': 'storage', 'operation': OPERATION, 'artifact_kind': 'installed',
        'timeout_seconds': 7200, 'requires': [key_for(host, 'B05'), file_case], 'fixture': 'owned-loop',
        'privilege': 'mixed', 'phase': 'exercise', 'cleanup': 'release-owned-device',
        'parameters': parameters, 'assertions': steps,
    }


def exercise_namespace(case, fixture, chain, payload):
    try:
        with fixture.mount_guard() as guard:
            receipt = run_namespace_phase(guard, payload, 'write', case.work / 'device-namespace')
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


def exercise_features(case, fixture, chain, account):
    filesystem = fixture.filesystem
    try:
        with fixture.mount_guard() as guard:
            features = OBSERVE_FEATURES[filesystem](guard, chain[filesystem], account.pw_uid)
    except (OSError, ValueError) as error:
        features = {'error_type': type(error).__name__, 'errno': getattr(error, 'errno', None)}
    case.add_evidence(filesystem + '-filesystem-features', features)
    case.check(filesystem + '-feature-observations-recorded', features.keys() == {'journal', 'copy-on-write', 'acl'})


def linux_luks_device(case, inputs, identity, state, archive, owner):
    selection = case.recipe['parameters']['profile']
    filesystem, backend = selection['filesystem'], selection['backend']
    luks_format = FORMATS[backend]
    veracrypt = luks_format == 'tcrypt'
    if (identity.system != 'Linux' or os.getuid() != identity.uid or os.geteuid() != identity.uid or identity.uid <= 0
            or case.recipe != luks_device_recipe(identity.host_id, filesystem, backend=backend)
            or any(owner.get(name) != getattr(identity, name) for name in ('host_id', 'uid', 'boot', 'machine'))):
        raise ValueError('Encrypted device storage requires its original native login, recipe and host lock')
    binary = installed_candidate(case, state)
    if not Path('/dev/loop-control').is_char_device():
        case.block('device', {'capability': 'native-loop-control', 'available': False})
    base = DEVICE_BASES[filesystem]
    capacity = allocation_capacity({'luks-device-image': (base, UFS_DEVICE_BYTES)})
    case.add_evidence('luks-device-capacity', capacity)
    if not capacity['ready']:
        case.block('setup', {'capability': 'luks-device-capacity', 'path': base})
    try:
        python, account = administrator_python(), unrelated_account()
    except (KeyError, OSError, ValueError) as error:
        case.block('setup', {'capability': 'native-luks-device-caller-access', 'error': str(error)})
    environment = private_environment(case, inputs)
    drivers = {filesystem}
    ufs2_driver_sha256 = None
    if filesystem == 'ntfs':
        drivers = {require_native_ntfs(case, identity, environment)}
    if filesystem == 'exfat':
        require_exfat_formatter(case)
    if filesystem == 'ufs1':
        drivers = {'ufs'}
        module_sha256 = admit_writable_ufs1(case, identity)
    if filesystem == 'ufs2':
        drivers = {'fuse', 'fuse.ufs'}
        ufs2_driver_sha256 = admit_corrected_ufs2_driver(case, inputs)
    if filesystem in {'ufs1', 'ufs2'}:
        formatter = read_ufs_formatter(environment)
        if not formatter['ready']:
            case.block('setup', {'capability': 'tool.makefs-freebsd', 'observed': formatter})
        case.add_evidence('ufs-formatter', formatter)
        case.check('ufs-formatter-ready', True)
    if filesystem == 'hammer2':
        require_hammer2_formatter(case)
    if filesystem == 'zfs':
        require_zfs_tools(case)
    if filesystem == 'apfs':
        require_apfs_formatter(case)
    require_sqlite_runtime(case, inputs, environment)
    payload = load_payload_inputs(str(prepare_storage_case_inputs(case, archive)))
    _, initial = capture_storage(case, inputs, identity, environment, 'storage-before')
    if initial.get('valid') is not True:
        case.block('setup', {'capability': 'native-storage-inventory'})
    case.check('storage-inventory-readable', True)
    fixture = UfsDeviceFixture(case, identity, owner, environment, python, filesystem=filesystem,
                               luks_format=luks_format, ufs2_driver_sha256=ufs2_driver_sha256)
    cli = [identity.sudo, '-n', '--', binary]
    secret = secrets.token_urlsafe(32).encode('ascii')

    def terminal(label, command, prompts, *, quick_image=None):
        result = case.private_terminal_operation(label, [*cli, *command], case.work, environment, inputs,
                                                 prompts, [secret] * len(prompts), timeout_seconds=900,
                                                 owned_quick_format_image=quick_image)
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
        # Cryptsetup names the verified backing image of an existing loop in its prompt.
        passphrase_prompt = f"Enter passphrase for {fixture.claim['image']}:"
        from lurker_lab.suites.storage.storage_commands import method_options
        release = [*cli, 'unmount', *method_options(backend), point]
        case.check('device-identity-before-create', fixture.observe('closed') == closed)
        prompts = ['Enter password:', 'Re-enter password:', passphrase_prompt] if veracrypt else [
            passphrase_prompt, 'Verify passphrase:', passphrase_prompt,
        ]
        terminal('create', ['create', *method_options(backend), '--cipher', 'aes', '--filesystem', filesystem, '--force', loop],
                 prompts, quick_image=fixture.claim['image'] if veracrypt else None)
        profile = (fixture.observe('profile') or {}).get('profile')
        geometry = profile if not veracrypt or profile is None else {name: profile[name] for name in ('format', 'payload_bytes')}
        case.check(f'device-{luks_format}-profile-match', storage_default_backend_matches(geometry, luks_format=luks_format)
                   and (filesystem != 'ufs1' or veracrypt or profile['sector_bytes'] == 512))
        for index, phase in enumerate(PHASES):
            case.check('device-identity-before-open-' + phase, fixture.observe('closed') == closed)
            open_type = backend if phase == 'write' or veracrypt else 'auto'
            terminal('open-' + phase, ['mount', *method_options(open_type), loop, point], [passphrase_prompt])
            mounted = fixture.observe('mounted')
            # The current mount is verified separately at each open.
            current_fs = {name: value for name, value in (mounted or {}).get(filesystem, {}).items()
                          if name not in {'device', 'device_path', 'mount', 'mount_id', 'mapper', 'driver'}}
            case.check('open-' + phase + '-mounted-chain-match', mounted is not None and mounted['profile'] == profile
                       and mounted['mount']['filesystem'] in drivers and bool(current_fs) and first_fs in (None, current_fs))
            if filesystem == 'ufs1':
                loaded = read_ufs_module(identity, require_loaded=True)
                case.add_evidence('ufs-loaded-driver-' + phase, loaded)
                case.check('open-' + phase + '-ufs-driver-match', loaded['ready'] and loaded['module']['sha256'] == module_sha256)
            first_fs = current_fs
            fixture.state = {'status': 'open', 'next_phase': index, 'current_chain': mounted}
            exercise_payload(case, phase, fixture, mounted, payload)
            if phase == 'write':
                exercise_namespace(case, fixture, mounted, payload)
            if phase == 'verify' or filesystem == 'ntfs':
                verify_reopened_access(case, fixture, account, filesystem=filesystem, phase=phase)
            if phase == 'verify':
                exercise_features(case, fixture, mounted, account)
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
