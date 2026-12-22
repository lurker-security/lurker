"""Hold the original native mount busy and verify refusal of close."""

import os

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from lurker_lab.suites.packages.installed_helper import installed_package_unchanged
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from .mounted_namespace import protected_payload_snapshot
from .payload_inputs import load_payload_inputs
from .storage_busy_recipe import BUSY_CLOSE_ASSERTIONS
from .storage_inventory import capture_storage
from .storage_recipe import storage_case_recipe


def observe_busy_close(case, frontend, fixture, input_directory):
    case.guard()
    offset = len(case.steps)
    profile = case.recipe['parameters']['profile']
    format_name = {'luks1': 'luks1', 'veracrypt': 'tcrypt'}.get(profile['backend'], 'luks2')
    if (case.recipe['id'] not in {'V06', 'R04'} or fixture.claim.get('luks_format', 'luks2') != format_name
            or not matches_recipe(case, storage_case_recipe(fixture.identity.host_id, case.recipe['id'], backend=profile['backend']))
            or case.status != 'PASS' or case.retained or fixture.case is not case or fixture.uncertain
            or [step['id'] for step in case.recipe['assertions'][offset:offset + len(BUSY_CLOSE_ASSERTIONS)]]
            != list(BUSY_CLOSE_ASSERTIONS)
            or fixture.state['status'] != 'open' or fixture.state['next_phase'] != 0
            or frontend.last_dispatched != 'open-write' or frontend.next_action != 2):
        raise ValueError('Busy close requires its original open native fixture')
    installed = installed_package_unchanged(frontend.state)
    case.add_evidence('busy-close-installed-source', installed)
    case.check(BUSY_CLOSE_ASSERTIONS[0], installed.get('bytes_match') is True and installed.get('admin_owned') is True)
    try:
        argv = frontend.command_argv('close-write', fixture.claim['image'], fixture.claim['mountpoint'])
    except (OSError, ValueError) as error:
        case.add_evidence('busy-close-command-error', {'error_type': type(error).__name__})
        case.check('busy-close-fixture-ready', False)
        return
    payloads = load_payload_inputs(str(input_directory))
    original_cwd = open_mount_directory(os.getcwd())
    try:
        with fixture.mount_guard() as guard:
            check_busy_close(case, fixture, guard, original_cwd, payloads, argv)
        released = mount_root_metadata(os.stat('.')) == mount_root_metadata(os.fstat(original_cwd))
    finally:
        os.close(original_cwd)
    case.check('busy-close-consumer-released', released)


def check_busy_close(case, fixture, guard, original_cwd, payloads, argv):
    claim = fixture.claim
    mount = guard.check(writable=True)
    original = storage_source_record(os.stat(claim['image'], follow_symlinks=False))
    payload = protected_payload_snapshot(guard, payloads, 'write')
    _, inventory = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'busy-close-before')
    case.check('busy-close-fixture-ready', inventory.get('valid') is True and original == claim['source']
               and mount == fixture.state['current_chain']['mount'] and payload.get('all_bytes_match') is True)

    # The test worker itself is the consumer. Only the CLI child runs from
    # outside the mount. Restore the worker's original cwd before any retry.
    os.fchdir(guard.descriptor)
    result = None
    stable = data_match = False
    try:
        cwd = mount_root_metadata(os.stat('.'))
        active = os.getcwd() == claim['mountpoint'] and cwd == mount['root'] and guard.check(writable=True) == mount
        case.add_evidence('busy-close-consumer', {'pid': os.getpid(), 'cwd_is_owned_mount': active, 'root': cwd})
        case.check('busy-close-consumer-admitted', active)
        result = case.private_operation('busy-close', argv, case.work, fixture.environment, fixture.inputs, timeout_seconds=90)
        if result['status'] == 'completed' and not case.retained:
            _, after = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'busy-close-after')
            stable = (after == inventory and guard.check(writable=True) == mount
                      and mount_root_metadata(os.stat('.')) == cwd
                      and storage_source_record(os.stat(claim['image'], follow_symlinks=False)) == original)
            if stable:
                observed = protected_payload_snapshot(guard, payloads, 'write')
                data_match = observed == payload
                case.add_evidence('busy-close-protected-payload', observed)
    except (OSError, ValueError) as error:
        case.add_evidence('busy-close-observation-error', {'error_type': type(error).__name__})
    finally:
        try:
            os.fchdir(original_cwd)
        except OSError:
            fixture.uncertain = True
            raise
        if not stable or not data_match:
            fixture.uncertain = True
        case.add_evidence('busy-close-preservation', {'mount_and_source_stable': stable, 'payload_unchanged': data_match})
    if result is None:
        case.check('busy-close-terminal-protocol', False)
    terminal_check(case, 'busy-close-terminal-protocol', result)
    case.check('busy-close-refused', type(result['exit']) is int and result['exit'] > 0
               and result['diagnostics'].get('unmount-refused') is True and result['diagnostics'].get('target-busy') is True)
    case.check('busy-close-native-storage-unchanged', stable)
    case.check('busy-close-payload-unchanged', data_match)
