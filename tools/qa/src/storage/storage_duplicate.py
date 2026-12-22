"""Request two credential-free opens against the original mounted file vault."""

import os

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from .mounted_namespace import protected_payload_snapshot
from lurker_lab.suites.netbsd.netbsd_cgd_parameters import read_cgd_sidecar
from .payload_inputs import load_payload_inputs
from .storage_duplicate_recipe import DUPLICATE_ASSERTIONS, DUPLICATE_INPUTS
from .storage_inventory import capture_storage
from .storage_recipe import storage_case_recipe


ALIAS = 'duplicate-source'
TARGET = 'duplicate-mount'


def observe_file_duplicate_opens(case, frontend, fixture, input_directory):
    case.guard()
    offset = len(case.steps)
    claim = fixture.claim
    profile = case.recipe['parameters']['profile']
    backend = profile['backend']
    format_name = {'luks1': 'luks1', 'veracrypt': 'tcrypt'}.get(backend, 'luks2')
    if (not matches_recipe(case, storage_case_recipe(fixture.identity.host_id, 'V05', backend=backend))
            or claim.get('luks_format', 'luks2') != format_name
            or case.status != 'PASS' or case.retained or fixture.case is not case or fixture.uncertain
            or [step['id'] for step in case.recipe['assertions'][offset:offset + len(DUPLICATE_ASSERTIONS)]]
            != list(DUPLICATE_ASSERTIONS)
            or fixture.state['status'] != 'open' or fixture.state['next_phase'] != 0
            or frontend.last_dispatched != 'open-write' or frontend.next_action != 2):
        raise ValueError('Duplicate V05 requires its original open native file vault')
    installed = installed_package_unchanged(frontend.state)
    case.add_evidence('duplicate-installed-source', installed)
    case.check(DUPLICATE_ASSERTIONS[0], installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    payloads = load_payload_inputs(str(input_directory))
    parent = open_mount_directory(claim['source_parent'])
    try:
        with fixture.mount_guard() as guard:
            probe_duplicate_sources(case, frontend, fixture, guard, parent, payloads)
    finally:
        os.close(parent)


def probe_duplicate_sources(case, frontend, fixture, guard, parent, payloads):
    claim = fixture.claim
    source = claim['source']
    source_parent = claim['source_parent']
    alias_source = source | {'links': 2}
    mount = guard.check(writable=True)
    payload = protected_payload_snapshot(guard, payloads, 'write')
    _, inventory = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'duplicate-before')
    netbsd = fixture.identity.system == 'NetBSD'
    names = {'image', 'image.cgdparams'} if netbsd else {'image'}
    case.check('duplicate-fixture-ready', inventory.get('valid') is True
               and mount == fixture.state['current_chain']['mount']
               and payload.get('all_bytes_match') is True
               and mount_root_metadata(os.fstat(parent)) == claim['source_parent_identity']
               and source_record(parent, 'image') == source and set(os.listdir(parent)) == names
               and original_sidecar(fixture, parent))

    # The second destination must be an independently owned, empty directory.
    # Using the active mountpoint could hide a broken source-ownership check.
    leaf = TARGET if fixture.identity.system == 'Linux' else 'dup'
    os.mkdir(leaf, 0o700, dir_fd=parent)
    target = source_parent + '/' + leaf
    descriptor = None
    alias_created = False
    retired = False
    try:
        descriptor = open_mount_directory(target)
        target_identity = mount_root_metadata(os.fstat(descriptor))
        if target_identity['mode'] != 0o40700 or target_identity['uid'] != fixture.identity.uid:
            raise ValueError('Duplicate V05 destination differs from its original private directory')
        for label in DUPLICATE_INPUTS:
            hardlink = label == 'hardlink'
            if hardlink:
                os.link('image', ALIAS, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                alias_created = True
                if source_record(parent, ALIAS) != alias_source:
                    raise ValueError('Duplicate V05 alias differs from the original source inode')
            expected = alias_source if hardlink else source
            image = source_parent + '/' + ALIAS if hardlink else claim['image']
            if source_record(parent, 'image') != expected or not target_unchanged(parent, descriptor, leaf):
                raise ValueError('Duplicate V05 fixture changed before its request')
            check_duplicate_open(case, frontend, fixture, guard, parent, descriptor, label, image, target,
                                 expected, mount, payloads, payload, inventory)
    finally:
        try:
            if not fixture.uncertain and not case.retained and descriptor is not None:
                if alias_created and source_record(parent, ALIAS) == source_record(parent, 'image') == alias_source:
                    os.unlink(ALIAS, dir_fd=parent)
                if target_unchanged(parent, descriptor, leaf) and source_record(parent, 'image') == source:
                    os.rmdir(leaf, dir_fd=parent)
                    retired = set(os.listdir(parent)) == names and original_sidecar(fixture, parent)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if not retired:
                fixture.uncertain = True
            case.add_evidence('duplicate-leaves-cleanup', {'retired': retired})
    case.check('duplicate-leaves-retired', retired)


def source_record(parent, name):
    return storage_source_record(os.stat(name, dir_fd=parent, follow_symlinks=False))


def original_sidecar(fixture, parent):
    if fixture.identity.system != 'NetBSD':
        return True
    claim = fixture.claim
    return read_cgd_sidecar(parent, 'image', fixture.identity.uid, claim['gid'], verification='ffs') == claim['profile']['sidecar']


def target_unchanged(parent, descriptor, leaf):
    return (mount_root_metadata(os.stat(leaf, dir_fd=parent, follow_symlinks=False))
            == mount_root_metadata(os.fstat(descriptor)) and not os.listdir(descriptor))


def dragonfly_hardlink_inventory_matches(before, after, vnode, source, alias):
    """Allow the same kernel vnode to display the other name of its backing inode."""
    unit = 'vn' + str(vnode['unit'])
    if (vnode['path'] != '/dev/' + unit or vnode['source'] != source['path']
            or (vnode['device'], vnode['inode']) != (source['device'], source['inode'])):
        return False
    original = [row for row in before['vnodes'] if row['device'] == unit]
    prefix = f"{unit}: covering {source['path']} on "
    if (len(original) != 1 or not original[0]['observation'].startswith(prefix)
            or not original[0]['observation'].endswith(f", inode {source['inode']}")):
        return False
    suffix = original[0]['observation'][len(prefix):]
    alternate = {'device': unit, 'observation': f'{unit}: covering {alias} on {suffix}'}
    return after == before | {'vnodes': [alternate if row == original[0] else row for row in before['vnodes']]}


def check_duplicate_open(case, frontend, fixture, guard, parent, descriptor, label, image,
                         target, expected, mount, payloads, payload, inventory):
    name = 'duplicate-' + label
    argv = frontend.command_argv('open-write', image, target)
    stable = data_match = False
    result = None
    try:
        result = case.private_operation(name, argv, case.work, fixture.environment, fixture.inputs, timeout_seconds=90)
        if result['status'] == 'completed' and not case.retained:
            _, current = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, name + '-after')
            same_inventory = current == inventory
            if not same_inventory and label == 'hardlink' and fixture.identity.system == 'DragonFly':
                same_inventory = (source_record(parent, ALIAS) == expected and dragonfly_hardlink_inventory_matches(
                    inventory, current, fixture.state['current_chain']['vnode'],
                    expected | {'path': fixture.claim['image']}, image,
                ))
                case.add_evidence(name + '-vnode-display-path', {'changed_to_original_alias': same_inventory})
            stable = (same_inventory and target_unchanged(parent, descriptor, os.path.basename(target))
                      and source_record(parent, 'image') == expected and original_sidecar(fixture, parent)
                      and guard.check(writable=True) == mount)
            if stable:
                observed = protected_payload_snapshot(guard, payloads, 'write')
                data_match = observed == payload
                case.add_evidence(name + '-protected-payload', observed)
    except (OSError, ValueError) as error:
        case.add_evidence(name + '-observation-error', {'error_type': type(error).__name__})
    finally:
        if not stable or not data_match:
            fixture.uncertain = True
        case.add_evidence(name + '-preservation', {'mount_and_source_stable': stable, 'payload_unchanged': data_match})
    if result is None:
        case.check(name + '-terminal-protocol', False)
    terminal_check(case, name + '-terminal-protocol', result)
    case.check(name + '-refused', type(result['exit']) is int and result['exit'] > 0
               and any(value is True for value in result['diagnostics'].values()))
    case.check(name + '-original-mount-stable', stable)
    case.check(name + '-payload-unchanged', data_match)
