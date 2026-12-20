"""Write and reopen the original encrypted file across one native reboot."""

import hashlib
import os
from pathlib import Path
import secrets

from lurker_lab.common.records import atomic_bytes
from lurker_lab.common.dragonfly_mapper import LOAD as LOAD_DRAGONFLY_MAPPER
from lurker_lab.common.transport.guest_reboot import PREFLIGHT
from lurker_lab.common.netbsd_zfs_shutdown import HOOK as NETBSD_ZFS_HOOK, hook_command
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.dragonfly.dragonfly_fixture_case import DragonFlyStorageFixture
from lurker_lab.suites.dragonfly.dragonfly_reboot_recipe import dragonfly_reboot_recipe
from lurker_lab.suites.freebsd.freebsd_reboot_case import RebootCasePending
from lurker_lab.suites.packages.installed import private_environment
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from .linux_reboot_recipe import linux_reboot_recipe
from lurker_lab.suites.storage.mounted_identity import mounted_mode_matches
from lurker_lab.suites.netbsd.netbsd_fixture_case import NetBSDStorageFixture
from lurker_lab.suites.netbsd.netbsd_reboot_recipe import netbsd_reboot_recipe
from lurker_lab.suites.netbsd.netbsd_storage_smoke import netbsd_backend_matches
from lurker_lab.suites.netbsd.netbsd_zfs_backing import normal_reboot_import, validate_netbsd_cgd_pool_name
from lurker_lab.suites.openbsd.openbsd_fixture_case import OpenBSDStorageFixture
from lurker_lab.suites.openbsd.openbsd_reboot_recipe import openbsd_reboot_recipe
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs
from lurker_lab.suites.storage.storage_cli_frontend import CliStorageFrontend
from lurker_lab.suites.storage.storage_fixture_case import LinuxStorageFixture, StorageFixtureFailure
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_payload_case import storage_payload_case
from lurker_lab.suites.storage.storage_smoke import (storage_default_backend_matches, storage_leaf_matches, storage_open_chain_matches,
                            storage_original_command_terminal, storage_resources_released)
from lurker_lab.suites.storage.storage_smoke_cleanup import cleanup_storage_smoke


def observe(fixture, action, assertion):
    try:
        return fixture.call(action)
    except StorageFixtureFailure as error:
        result = error.result
        fixture.case.check(assertion, False, argv=result.get('argv', []), exit_value=result.get('exit'),
                           duration_ms=result.get('duration_ms', 0), log=result.get('published_log'),
                           failure_reason='timeout' if result.get('status') == 'timeout' else 'assertion')


def mounted_phase(fixture, frontend, payloads, phase, credential):
    case, claim, identity = fixture.case, fixture.claim, fixture.identity
    source = claim['source'] if identity.system == 'Linux' else None
    frontend.command('open-' + phase, claim['image'], claim['mountpoint'], credential, source=source)
    label = 'open-' + phase
    opened = observe(fixture, 'observe-' + label, label + '-source-chain-match')
    chain = opened['state']['current_chain']
    case.check(label + '-source-chain-match', storage_open_chain_matches(chain, claim, identity))
    try:
        with fixture.mount_guard() as guard:
            mount = guard.check()
    except (OSError, ValueError):
        mount = None
    case.check(label + '-mount-identity-match', mount == chain['mount'])
    case.check(label + '-caller-match', mount['root']['uid'] == identity.uid and mount['root']['gid'] == os.getgid()
               and mounted_mode_matches(mount, mount['root']['mode'], 0o40700))
    case.check(label + '-writable', mount['readonly'] is False)
    if phase == 'verify' and case.recipe['id'] == 'N06':
        pool = chain['zfs']['pool']
        validate_netbsd_cgd_pool_name(pool)
        operation = case.operation('shutdown-pool-import-history',
                                   [identity.sudo, '-n', '/sbin/zpool', 'history', pool],
                                   case.work, fixture.environment, timeout_seconds=30)
        completed = operation['status'] == 'completed' and operation['exit'] == 0 and not case.retained
        valid = completed and normal_reboot_import(bounded_regular_file(operation['log'], 65536).decode('ascii'), pool)
        case.check('original-exported-pool-imported-without-force', valid)
    storage_payload_case(case, fixture.inputs, fixture, payloads, phase)
    if phase != 'append':
        closed = frontend.command('close-' + phase, claim['image'], claim['mountpoint'])
        case.check('close-' + phase + '-original-processes-terminal', storage_original_command_terminal(closed))
        released = observe(fixture, 'observe-close-' + phase, 'close-' + phase + '-native-resources-released')
        case.check('close-' + phase + '-native-resources-released', storage_resources_released(released['state'], identity.system))


def start_vault(case, identity, frontend, fixture, payloads):
    claim = observe(fixture, 'prepare', 'source-parent-admitted')['claim']
    case.check('source-parent-admitted', claim['source'] is None and storage_leaf_matches(
        claim['source_parent'], claim['source_parent_identity'], identity.uid, os.getgid()))
    case.check('mountpoint-admitted', storage_leaf_matches(
        claim['mountpoint'], claim['mountpoint_identity'], identity.uid, os.getgid()))
    credential = secrets.token_urlsafe(32).encode('ascii')
    frontend.command('create', claim['image'], claim['mountpoint'], credential)
    bound = observe(fixture, 'bind-source', 'created-source-owned')['claim']
    source = bound['source']
    case.check('created-source-owned', source['uid'] == identity.uid and source['gid'] == os.getgid()
               and source['mode'] == 0o100600 and source['links'] == 1
               and source['bytes'] == case.recipe['parameters']['profile']['source_bytes'])
    if case.recipe['id'] == 'N06':
        case.check('created-backend-match', netbsd_backend_matches(bound['profile'], verification='disklabel'))
    elif identity.system != 'OpenBSD':
        case.check('created-backend-match', storage_default_backend_matches(
            bound['profile'], identity.system, luks_format=getattr(fixture, 'luks_format', 'luks2')))
    for phase in ('write', 'append'):
        mounted_phase(fixture, frontend, payloads, phase, credential)
    ready = observe(fixture, 'reboot-ready', 'open-fixture-ready-for-reboot')
    case.check('open-fixture-ready-for-reboot', ready['state']['reboot_from'] == identity.boot)
    atomic_bytes(case.work / 'reboot-credential', credential)
    return {'sequence': fixture.sequence, 'source': source, 'credential_sha256': hashlib.sha256(credential).hexdigest()}


def begin_storage_reboot_case(case, context):
    inputs, identity = context['inputs'], context['identity']
    if not context['allow_reboot']:
        case.block('setup', {'capability': 'disposable-reboot-guest', 'policy': 'site-reboot-guest-unassigned'})
    after_reboot = 'reboot_result' in context
    if after_reboot:
        boot = context['reboot_result']
        case.add_evidence('native-reboot-result', boot)
        case.check('normal-reboot-confirmed', boot['status'] == 'PASS' and boot['boot']['after'] == identity.record())
    else:
        config = case.operation('shutdown-config', ['/bin/sh', '-c', PREFLIGHT, 'guest-reboot',
                                identity.system, identity.release, identity.sudo], case.work, inputs.environment)
        if config['exit'] != 0 or config['status'] != 'completed' or case.retained:
            case.block('setup', {'capability': f'native-{identity.system.lower()}-normal-shutdown'})
        systemd = identity.system == 'Linux' and Path('/run/systemd/system').is_dir() and os.access('/usr/bin/systemctl', os.X_OK)
        case.add_evidence(identity.system.lower() + '-shutdown-route',
                          {'route': 'systemd' if systemd else 'shutdown', 'kernel': identity.release, 'boot': identity.boot})
    return after_reboot


def confirmed_round_handoff(owner, identity, history):
    """Recognize a host already advanced by a verified reboot in this round."""
    return (len(history) > 1 and len(history) == len(set(history))
            and owner.get('boot') == history[0] and identity.boot == history[-1])


def linux_reboot_case(case, context):
    identity = context['identity']
    backend = case.recipe['parameters']['profile']['backend']
    if identity.system != 'Linux' or case.recipe != linux_reboot_recipe(identity.host_id, backend=backend):
        raise ValueError('Linux reboot requires its frozen native case')
    return run_file_reboot_case(case, context, LinuxStorageFixture)


def netbsd_reboot_case(case, context):
    if context['identity'].system != 'NetBSD' or case.recipe != netbsd_reboot_recipe(case.recipe['id']):
        raise ValueError('NetBSD reboot requires its frozen native case')
    return run_file_reboot_case(case, context, NetBSDStorageFixture)


def openbsd_reboot_case(case, context):
    if context['identity'].system != 'OpenBSD' or case.recipe != openbsd_reboot_recipe():
        raise ValueError('OpenBSD reboot requires its frozen native case')
    return run_file_reboot_case(case, context, OpenBSDStorageFixture)


def dragonfly_reboot_case(case, context):
    if context['identity'].system != 'DragonFly' or case.recipe != dragonfly_reboot_recipe():
        raise ValueError('DragonFly reboot requires its frozen native case')
    return run_file_reboot_case(case, context, DragonFlyStorageFixture)


def run_file_reboot_case(case, context, fixture_type):
    inputs, identity, state, owner = (context[name] for name in ('inputs', 'identity', 'state', 'lock'))
    after_reboot = begin_storage_reboot_case(case, context)
    environment = private_environment(case, inputs, after_reboot=after_reboot)
    frontend = CliStorageFrontend(case, inputs, identity, state, environment, owner=owner, after_reboot=after_reboot)
    if case.recipe['id'] == 'N06':
        if not after_reboot:
            result = case.operation('shutdown-zfs-hook', hook_command(identity.sudo, 'verify'), case.work, environment,
                                    control_input=NETBSD_ZFS_HOOK.encode('ascii'), timeout_seconds=30)
            if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
                case.block('setup', {'capability': 'netbsd.ordered-zfs-shutdown-hook'})
        load = ('/sbin/modstat | /usr/bin/grep -q "^zfs[[:space:]]" || /sbin/modload zfs\n'
                '/sbin/zpool list -o name')
        result = case.operation('reboot-enable-netbsd-zfs' if after_reboot else 'enable-netbsd-zfs',
                                [identity.sudo, '-n', '/bin/sh', '-ec', load], case.work, environment, timeout_seconds=30)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            if after_reboot:
                case.check('original-reboot-resources-released', False)
            case.block('setup', {'capability': 'netbsd.zfs-module'})
    if identity.system == 'DragonFly' and (after_reboot or confirmed_round_handoff(
            owner, identity, context.get('confirmed_boot_history', ()))):
        argv = [identity.sudo, '-n', '--', '/bin/sh', '-c', LOAD_DRAGONFLY_MAPPER, 'lurker-lab-dragonfly-mapper']
        label = 'reboot-enable-dragonfly-mapper' if after_reboot else 'enable-dragonfly-mapper'
        result = case.operation(label, argv, case.work, environment, timeout_seconds=60)
        if result['status'] != 'completed' or result['exit'] != 0 or case.retained:
            if after_reboot:
                case.check('original-reboot-resources-released', False)
            else:
                case.block('setup', {'capability': 'dragonfly.device-mapper-targets', 'problem': 'native-module-load-failed'})
    payloads = case.work / 'storage-inputs' if after_reboot else prepare_storage_case_inputs(case, context['archive'])
    _, before = capture_storage(case, inputs, identity, environment, 'reboot-storage-before' if after_reboot else 'storage-before')
    if not after_reboot:
        if before.get('valid') is not True:
            case.block('setup', {'capability': 'native-storage-inventory'})
        case.check('storage-inventory-readable', True)
    fixture = fixture_type(case, inputs, identity, environment, owner, after_reboot=after_reboot)
    waiting_for_reboot = False
    secret_file = case.work / 'reboot-credential'
    try:
        if not after_reboot:
            checkpoint = start_vault(case, identity, frontend, fixture, payloads)
            waiting_for_reboot = True
            raise RebootCasePending(checkpoint)
        checkpoint = context['reboot_checkpoint']
        credential = regular_bytes(case.work, secret_file.name)
        if hashlib.sha256(credential).hexdigest() != checkpoint['credential_sha256']:
            raise ValueError('Reboot credential differs from the original case')
        fixture.sequence = checkpoint['sequence']
        observed = observe(fixture, 'inspect', 'original-reboot-resources-released')
        if observed['claim']['source'] != checkpoint['source']:
            case.check('original-reboot-resources-released', False)
        released = observe(fixture, 'observe-reboot', 'original-reboot-resources-released')
        if case.recipe['id'] == 'N06':
            case.add_evidence('native-zfs-shutdown-export', released['state']['shutdown_export'])
        case.check('original-reboot-resources-released', before.get('valid') is True
                   and released['state']['reboot_after'] == identity.boot
                   and storage_resources_released(released['state'], identity.system))
        mounted_phase(fixture, frontend, payloads, 'verify', credential)
        final = observe(fixture, 'verify-closed', 'source-identity-stable')
        case.check('source-identity-stable', final['claim']['source'] == released['claim']['source']
                   and final['state']['next_phase'] == 3)
        installed = installed_package_unchanged(state)
        case.add_evidence('installed-source-final', installed)
        case.check('installed-source-unchanged', installed['bytes_match'] and installed['admin_owned'])
    finally:
        if not waiting_for_reboot:
            cleanup = cleanup_storage_smoke(case, inputs, identity, environment, frontend, fixture, before)
            if cleanup['clean']:
                secret_file.unlink(missing_ok=True)
    case.check('native-inventory-restored', cleanup['inventory_restored'] and not case.retained)
    case.check('cleanup-complete', cleanup['clean'])
