"""Observe owner and unrelated-user access on the BSD directory vault."""

import os
import pwd

from lurker_lab.common.records import json_bytes
from .bsd_file_lifecycle import observe_pathconf_feature
from .bsd_reader_admin import bounded_regular_file
from .bsd_storage_access import TRAVERSAL_CONTROL, administrator_bsd_access_source, unrelated_bsd_access_denied
from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard
from lurker_lab.suites.storage.mounted_namespace import protected_payload_snapshot
from lurker_lab.suites.storage.payload_inputs import load_payload_inputs


def observe_unrelated_directory(lifecycle, user, *, allow_root_read=False, trusted_parent=False):
    case = lifecycle.case
    parent = lifecycle.point.parent
    leaf = lifecycle.point.name
    allow_confirmed_reboot = getattr(lifecycle, 'reboot_backing', False)
    program = administrator_bsd_access_source(lifecycle.identity.system, directory=True, mount_leaf=leaf,
                                             trusted_parent=trusted_parent, allow_confirmed_reboot=allow_confirmed_reboot)
    held = open_mount_directory(str(parent))
    marker = 'traversal-control'
    original_marker = None
    try:
        info = os.fstat(held)
        required = (0, 0o40755, {leaf, marker}) if trusted_parent else (lifecycle.identity.uid, 0o40700, {leaf})
        if (info.st_uid, info.st_mode, set(os.listdir(held))) != required:
            raise ValueError('BSD directory access requires the original private mount parent')
        if not trusted_parent:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open(marker, flags, 0o644, dir_fd=held)
            with os.fdopen(descriptor, 'wb') as stream:
                original_marker = os.fstat(stream.fileno())
                stream.write(TRAVERSAL_CONTROL)
                os.fchmod(stream.fileno(), 0o644)
            os.fchmod(held, 0o711)
        expected = mount_root_metadata(os.fstat(held))
        sudo = [lifecycle.sudo, '-n', '--'] if isinstance(lifecycle.sudo, str) else lifecycle.sudo
        command = [*sudo, lifecycle.admin, '-I', '-S', '-B', '-c', program]
        request = {'schema': 1, 'lock': lifecycle.owner, 'parent': expected}
        result = case.operation('directory-unrelated-access', command, parent, lifecycle.environment, timeout_seconds=30,
                                control_input=json_bytes(request))
        observed = None
        if result['status'] == 'completed' and result['exit'] == 0 and not case.retained:
            observed = load_json(bounded_regular_file(result['log'], 4096))
        case.add_evidence('directory-unrelated-observation', {'observed': observed})
        return unrelated_bsd_access_denied(observed, expected, user.pw_uid, user.pw_gid, allow_root_read=allow_root_read)
    finally:
        try:
            if original_marker is not None:
                os.fchmod(held, 0o700)
                if not os.path.samestat(original_marker, os.stat(marker, dir_fd=held, follow_symlinks=False)):
                    raise ValueError('BSD traversal control changed its original file identity')
                os.unlink(marker, dir_fd=held)
        finally:
            os.close(held)


def bsd_directory_access_and_features(lifecycle, mount):
    case = lifecycle.case
    account = pwd.getpwnam('nobody')
    inputs = load_payload_inputs(str(case.work / 'storage-inputs'))
    with MountGuard(str(lifecycle.point), mount, lifecycle.identity.uid, probe=lifecycle.probe) as guard:
        owner = guard.check(writable=True)['root']
        payload = protected_payload_snapshot(guard, inputs, 'verify')
        case.add_evidence('directory-owner-access', payload)
        case.check('directory-owner-access', payload['all_bytes_match'] and owner['uid'] == lifecycle.identity.uid
                   and owner['uid'] == os.getuid() == os.geteuid() and owner['gid'] == os.getgid())
        denied = observe_unrelated_directory(lifecycle, account)
        case.check('directory-unrelated-access-denied', denied and guard.check(writable=True) == mount,
                   failure_reason='timeout' if case.retained else 'assertion')
        features = {'journal': {'status': 'inapplicable', 'filesystem': mount['filesystem']},
                    'copy-on-write': observe_pathconf_feature(guard.descriptor, ('PC_CLONE', 'PC_REFLINK')),
                    'acl': observe_pathconf_feature(guard.descriptor, ('PC_ACL_EXTENDED', 'PC_ACL_NFS4'))}
        case.add_evidence('directory-filesystem-features', features)
        case.check('directory-feature-observations-recorded', guard.check(writable=True) == mount)
