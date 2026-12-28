"""Exercise installed Linux `--force` on the original private file fixture."""

import hashlib
import os

from lurker_lab.suites.cases import matches_recipe
from lurker_lab.suites.file_crypto.age_passphrase import terminal_check
from .linux_file_publication import ReplacementWatch
from .linux_force_recipe import linux_force_recipe
from .linux_loop_identity import storage_source_record
from .linux_luks2_profile import read_luks2_profile
from .linux_state import storage_restored
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_namespace import protected_payload_snapshot
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.storage_commands import storage_cli_command
from lurker_lab.suites.storage.storage_inventory import capture_storage
from lurker_lab.suites.storage.storage_keyfile_regression import keyfile_arguments
from lurker_lab.suites.storage.storage_prompts import linux_prompt_context, private_image_record, storage_prompt_sequence


def force_command(case, frontend, fixture, keyfile):
    claim = fixture.claim
    credential = 'keyfile' if keyfile is not None else 'passphrase'
    if (not matches_recipe(case, linux_force_recipe(fixture.identity.host_id, credential)) or fixture.case is not case
            or fixture.identity.system != 'Linux' or case.status != 'PASS' or case.retained or fixture.uncertain):
        raise ValueError('L03 force create requires its original assigned Linux lifecycle')
    argv = storage_cli_command(fixture.identity.host_id, frontend.binary, 'create', claim['image'], claim['mountpoint'],
                               replace_existing=True)
    return keyfile_arguments(argv, case, 'create', keyfile) if keyfile is not None else argv


def fresh_source_names(parent):
    # Btrfs can return an empty first scan on the old directory stream after rename.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    scan = os.open('.', flags, dir_fd=parent)
    try:
        if mount_root_metadata(os.fstat(scan)) != mount_root_metadata(os.fstat(parent)):
            raise ValueError('L03 source scan changed its original directory identity')
        return set(os.listdir(scan))
    finally:
        os.close(scan)


def replace_closed_image(case, frontend, fixture, passphrase, keyfile, baseline):
    argv = force_command(case, frontend, fixture, keyfile)
    claim = fixture.claim
    if (fixture.state['status'] != 'prepared' or fixture.state['next_phase'] != 0 or claim['source'] is not None
            or frontend.last_dispatched != 'create' or frontend.next_action != 1):
        raise ValueError('L03 replacement must precede the first binding of the successful new image')
    parent = open_mount_directory(claim['source_parent'])
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open('image', flags, dir_fd=parent)
        with os.fdopen(descriptor, 'rb') as original:
            initial = os.fstat(descriptor)
            source = storage_source_record(initial)
            _, inventory = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'force-closed-before')
            ready = (private_image_record(source, fixture.identity.uid)
                     and mount_root_metadata(os.fstat(parent)) == claim['source_parent_identity']
                     and fresh_source_names(parent) == {'image'} and storage_restored(baseline, inventory))
            case.check('force-closed-original-ready', ready)
            prior = hashlib.file_digest(original, 'sha256').hexdigest()
            header = read_luks2_profile(descriptor)
            options, prompts = {}, []
            if keyfile is None:
                context = linux_prompt_context(fixture.identity.host_id, 'create', claim['image'], claim['mountpoint'],
                                               fixture.owner, lease_tools=frontend.lease_tools, replace_source=source)
                options['storage_context'] = context
                prompts = storage_prompt_sequence(context)
            with ReplacementWatch(parent) as watch:
                result = case.private_terminal_operation('force-closed', argv, case.work, fixture.environment, fixture.inputs,
                                                         prompts, [passphrase] * len(prompts), timeout_seconds=600, **options)
                terminal_check(case, 'force-closed-terminal-protocol', result)
                case.check('force-closed-exit', result['exit'])
                atomic = watch.published('image')
            new = os.stat('image', dir_fd=parent, follow_symlinks=False)
            original.seek(0)
            prior_unchanged = hashlib.file_digest(original, 'sha256').hexdigest() == prior
            retired = os.fstat(descriptor)
            with os.fdopen(os.open('image', flags, dir_fd=parent), 'rb') as replacement:
                replacement_record = storage_source_record(os.fstat(replacement.fileno()))
                replacement_header = read_luks2_profile(replacement.fileno())
            _, after = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'force-closed-after')
            single_image = fresh_source_names(parent) == {'image'}
            case.add_evidence('force-closed-publication', {'original': source, 'replacement': replacement_record,
                                                          'rename_observed': atomic, 'only_image_remains': single_image,
                                                          'events': watch.observations,
                                                          'original_sha256': prior,
                                                          'original_bytes_unchanged': prior_unchanged})
            return {
                'force-closed-atomic-publication': (atomic and source['device'] == new.st_dev
                                                    and source['inode'] != new.st_ino and single_image),
                'force-closed-original-unchanged': (prior_unchanged and retired.st_mtime_ns == initial.st_mtime_ns
                                                    and storage_source_record(retired) == source | {'links': 0}),
                'force-closed-new-header': (replacement_record == storage_source_record(new)
                                            and private_image_record(replacement_record, fixture.identity.uid)
                                            and header['uuid'] != replacement_header['uuid']),
                'force-closed-native-resources-unchanged': storage_restored(inventory, after),
            }
    finally:
        os.close(parent)


def refuse_open_replacement(case, frontend, fixture, keyfile, input_directory):
    argv = force_command(case, frontend, fixture, keyfile)
    claim, state = fixture.claim, fixture.state
    if (state['status'] != 'open' or state['next_phase'] != 0 or claim['source'] is None
            or frontend.last_dispatched != 'open-write' or frontend.next_action != 2):
        raise ValueError('L03 attached refusal requires its original writable mounted file')
    payloads = load_payload_inputs(str(input_directory))
    with fixture.mount_guard() as guard:
        expected = state['current_chain']['mount']
        initial = protected_payload_snapshot(guard, payloads, 'write')
        _, inventory = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'force-open-before')
        source = storage_source_record(os.lstat(claim['image']))
        case.check('force-open-original-ready', inventory.get('valid') is True and source == claim['source']
                   and initial['all_bytes_match'] and guard.check(writable=True) == expected)
        stable = same_data = False
        try:
            result = case.private_operation('force-open', argv, case.work, fixture.environment, fixture.inputs, timeout_seconds=90)
            if result['status'] == 'completed' and not case.retained:
                _, after = capture_storage(case, fixture.inputs, fixture.identity, fixture.environment, 'force-open-after')
                stable = (after == inventory and source == storage_source_record(os.lstat(claim['image']))
                          and guard.check(writable=True) == expected and os.listdir(claim['source_parent']) == ['image'])
                same_data = stable and protected_payload_snapshot(guard, payloads, 'write') == initial
        finally:
            if not stable or not same_data:
                fixture.uncertain = True
            case.add_evidence('force-open-preservation', {'native_storage_unchanged': stable, 'payload_unchanged': same_data})
        terminal_check(case, 'force-open-terminal-protocol', result)
        case.check('force-open-refused', type(result['exit']) is int and result['exit'] > 0
                   and any(value is True for value in result['diagnostics'].values()))
        case.check('force-open-native-storage-unchanged', stable)
        case.check('force-open-payload-unchanged', same_data)
