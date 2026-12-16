"""Freeze and verify the complete native macOS storage workload."""

import os
from pathlib import Path
import pwd

from lurker_lab.suites.bsd.bsd_directory_access import observe_unrelated_directory
from lurker_lab.suites.bsd.bsd_file_lifecycle import observe_pathconf_feature
from lurker_lab.suites.planning.catalog import assertion
from .macos_image_evidence import NATIVE_DOS_MOUNTS
from .macos_reopen import macos_payload_bound, macos_payload_receipt
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, protected_payload_snapshot
from lurker_lab.suites.storage.mounted_payload import payload_actions
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs
from lurker_lab.suites.storage.payload_spec import payload_expectations


PHASES = ('write', 'append', 'verify')
ACCESS = ('macos-owner-payload-private', 'macos-unrelated-payload-denied', 'macos-filesystem-features-recorded')
MOUNT_OWNER_CHECK = 'macos-owner-payload-match'


def macos_storage_assertions(*, filesystem=None):
    checks = []
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-original-native-mount')))
        checks.extend(assertion(phase + '-payload-' + action) for action in payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-' + action) for action in NAMESPACE_ACTIONS)
        if phase == 'verify':
            owner_check = MOUNT_OWNER_CHECK if filesystem in {*NATIVE_DOS_MOUNTS, 'ntfs'} else ACCESS[0]
            checks.extend(assertion(name) for name in (owner_check, *ACCESS[1:]))
        checks.extend((assertion(phase + '-volume-before-close'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-detached')))
    return checks


def verify_macos_storage_workload(lifecycle, phase, mount, *, compiled=None):
    namespace = phase == 'namespace'
    label = 'namespace' if namespace else phase + '-payload'
    result, observed = macos_payload_receipt(lifecycle, phase, phase, mount, compiled=compiled)
    actions = NAMESPACE_ACTIONS if namespace else payload_actions(phase)
    case = lifecycle.case
    try:
        entries = observed['actions']
        bound = macos_payload_bound(observed, lifecycle, phase, mount, compiled)
    except (AttributeError, TypeError, KeyError):
        entries, bound = [], False
    for index, action in enumerate(actions):
        entry = entries[index] if isinstance(entries, list) and index < len(entries) else {}
        matches = (bound and not case.retained and isinstance(entry, dict) and entry.get('id') == action
                   and entry.get('status') == 'PASS')
        if matches and index == len(actions) - 1:
            matches = result['exit'] == 0 and observed['status'] == 'PASS' and len(entries) == len(actions)
            if namespace:
                matches = matches and observed.get('protected_unchanged') is True
            else:
                files = observed.get('files', {})
                matches = (matches and isinstance(files, dict) and all(isinstance(entry, dict) for entry in files.values())
                           and {name: {field: entry.get(field) for field in ('bytes', 'sha256')}
                                for name, entry in files.items()} == payload_expectations(phase))
        case.check(label + '-' + action, matches, log=result['published_log'],
                   failure_reason='timeout' if result['status'] == 'timeout' else 'assertion')


def verify_macos_storage_access(lifecycle, mount, probe):
    case = lifecycle.case
    payloads = load_payload_inputs(str(lifecycle.payload_inputs))
    with MountGuard(lifecycle.mountpoint, mount, lifecycle.identity.uid, probe) as guard:
        snapshot = protected_payload_snapshot(guard, payloads, 'verify')
        owner, group = lifecycle.identity.uid, os.getgid()
        root = snapshot['root']
        files = snapshot['files'].values()
        owned = (root['uid'] == owner and root['gid'] == group
                 and all(item['uid'] == owner and item['gid'] == group for item in files))
        private_modes = root['mode'] == 0o40700 and all(item['mode'] == 0o100600 for item in files)
        case.add_evidence('macos-owner-payload', snapshot)
        ntfs = mount['filesystem'] == 'ntfs'
        uses_mount_modes = (mount['filesystem'] in NATIVE_DOS_MOUNTS.values()
                            or ntfs and lifecycle.volume['permissions'] is False)
        # Native FAT and NTFS with ownership disabled report mount-wide modes.
        owner_check = MOUNT_OWNER_CHECK if ntfs or uses_mount_modes else ACCESS[0]
        case.check(owner_check, snapshot['all_bytes_match'] and owned and (uses_mount_modes or private_modes))
        lifecycle.point = Path(lifecycle.mountpoint)
        denied = observe_unrelated_directory(lifecycle, pwd.getpwnam('nobody'), allow_root_read=True)
        case.check(ACCESS[1], denied and guard.check(writable=True) == mount)
        case.add_evidence('macos-filesystem-features', {
            'journal': {'status': 'unknown', 'filesystem': mount['filesystem']},
            'copy-on-write': observe_pathconf_feature(guard.descriptor, ('PC_CLONE', 'PC_REFLINK')),
            'acl': observe_pathconf_feature(guard.descriptor, ('PC_ACL_EXTENDED', 'PC_ACL_NFS4')),
        })
        case.check(ACCESS[2], guard.check(writable=True) == mount)
