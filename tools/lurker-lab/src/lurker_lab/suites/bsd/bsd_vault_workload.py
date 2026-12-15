"""Verify the fixed workload and account access on a held BSD vault mount."""

import pwd

from .bsd_directory_access import observe_unrelated_directory
from .bsd_file_lifecycle import observe_pathconf_feature
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import NAMESPACE_ACTIONS, protected_payload_snapshot, run_namespace_phase
from lurker_lab.suites.storage.mounted_payload import PayloadFailure, payload_actions, run_payload_phase
from lurker_lab.common.checks.native_probe import NativeProbeTimeout


def verify_bsd_vault_payload(lifecycle, phase, mount, payloads):
    case = lifecycle.case
    try:
        with MountGuard(lifecycle.mountpoint, mount, lifecycle.identity.uid, lifecycle.probe) as guard:
            receipt = run_payload_phase(guard, payloads, phase, case.work / ('mounted-' + phase))
    except PayloadFailure as error:
        receipt = error.receipt
    except NativeProbeTimeout as error:
        case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
        case.check(f'payload-{phase}-pinned-inputs', False, failure_reason='timeout')
    case.add_evidence('payload-' + phase, receipt)
    entries = receipt['actions']
    for index, action in enumerate(payload_actions(phase)):
        case.check(f'payload-{phase}-{action}', index < len(entries)
                   and entries[index]['id'] == action and entries[index]['status'] == 'PASS')


def verify_bsd_vault_namespace(lifecycle, mount, payloads, label, *, inner_filesystem=None):
    case = lifecycle.case
    try:
        with MountGuard(lifecycle.mountpoint, mount, lifecycle.identity.uid, lifecycle.probe) as guard:
            receipt = run_namespace_phase(guard, payloads, 'write', case.work / label, inner_filesystem=inner_filesystem)
    except PayloadFailure as error:
        receipt = error.receipt
    except NativeProbeTimeout as error:
        case.retained.append({'kind': 'process', **error.activity, 'reason': 'timeout'})
        case.check('namespace-' + NAMESPACE_ACTIONS[0], False, failure_reason='timeout')
    case.add_evidence(label, receipt)
    entries = receipt['actions']
    for index, action in enumerate(NAMESPACE_ACTIONS):
        case.check('namespace-' + action, index < len(entries)
                   and entries[index]['id'] == action and entries[index]['status'] == 'PASS')


def verify_bsd_vault_access(lifecycle, mount, payloads, *, file_modes=(0o100600,), trusted_parent=False):
    case = lifecycle.case
    with MountGuard(lifecycle.mountpoint, mount, lifecycle.identity.uid, lifecycle.probe) as guard:
        snapshot = protected_payload_snapshot(guard, payloads, 'verify')
        root = mount['root']
        private = all(item['uid'] == root['uid'] and item['gid'] == root['gid'] and item['mode'] in file_modes
                      for item in snapshot['files'].values())
        case.add_evidence('bsd-owner-payload', snapshot)
        case.check('bsd-owner-access', snapshot['all_bytes_match'] and private
                   and all(snapshot['root'][name] == root[name] for name in ('uid', 'gid', 'mode')))
        denied = observe_unrelated_directory(lifecycle, pwd.getpwnam('nobody'), trusted_parent=trusted_parent)
        case.check('bsd-unrelated-access-denied', denied and guard.check(writable=True) == mount,
                   failure_reason='timeout' if case.retained else 'assertion')
        case.add_evidence('bsd-filesystem-features', {
            'journal': {'status': 'unknown', 'filesystem': mount['filesystem']},
            'copy-on-write': observe_pathconf_feature(guard.descriptor, ('PC_CLONE', 'PC_REFLINK')),
            'acl': observe_pathconf_feature(guard.descriptor, ('PC_ACL_EXTENDED', 'PC_ACL_NFS4')),
        })
        case.check('bsd-filesystem-features-recorded', guard.check(writable=True) == mount)
