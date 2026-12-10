"""Observe login and unrelated-user access on the assigned directory mount."""

import os

from .bsd_reader_admin import bounded_regular_file
from .bundles import load_json
from .linux_btrfs_features import observe_file_features
from .mount_paths import open_mount_directory
from .mounted_identity import MountGuard
from .opensuse_ufs2_access import UNRELATED_ACCESS, unrelated_access_denied
from .payload_files import PAYLOAD_DIRECTORY


def observe_unrelated_directory_access(lifecycle, account):
    case, identity = lifecycle.case, lifecycle.identity
    parent = lifecycle.point.parent
    descriptor = open_mount_directory(str(parent))
    name = 'traversal-control'
    created = False
    try:
        info = os.fstat(descriptor)
        if info.st_uid != identity.uid or info.st_mode != 0o40700 or os.listdir(descriptor) != [lifecycle.point.name]:
            raise ValueError('Directory access requires the private mount parent with no other entries')
        control = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o644, dir_fd=descriptor)
        created = True
        with os.fdopen(control, 'wb') as stream:
            stream.write(b'Lurker traversal control\n')
            os.fchmod(stream.fileno(), 0o644)
        # Change only the synthetic mount parent. The private case tree still
        # prevents other users from reaching this directory by absolute path.
        os.fchmod(descriptor, 0o711)
        argv = [lifecycle.sudo, '-n', '--', '/usr/bin/setpriv', '--reuid', str(account.pw_uid),
                '--regid', str(account.pw_gid), '--clear-groups', '--no-new-privs', '--', lifecycle.admin,
                '-I', '-S', '-B', '-c', UNRELATED_ACCESS, str(lifecycle.point), PAYLOAD_DIRECTORY, 'inherited-parent']
        operation = case.operation('directory-unrelated-access', argv, parent, lifecycle.environment, timeout_seconds=30)
        if operation['status'] != 'completed' or operation['exit'] != 0 or case.retained:
            return None
        return load_json(bounded_regular_file(operation['log'], 4096))
    finally:
        try:
            if created:
                os.fchmod(descriptor, 0o700)
                os.unlink(name, dir_fd=descriptor)
        finally:
            os.close(descriptor)


def directory_access_and_features(lifecycle, mount, account):
    case, identity = lifecycle.case, lifecycle.identity
    owner = {'uid': os.getuid(), 'gid': os.getgid(), 'mount_root': mount['root']}
    case.add_evidence('directory-owner-access', owner)
    case.check('directory-owner-access', owner['uid'] == identity.uid == mount['root']['uid']
               and owner['gid'] == mount['root']['gid'])
    try:
        observed = observe_unrelated_directory_access(lifecycle, account)
    except (OSError, ValueError) as error:
        case.add_evidence('directory-access-error', {'problem': str(error)})
        observed = None
    case.add_evidence('directory-unrelated-observation', {'observed': observed})
    case.check('directory-unrelated-access-denied', unrelated_access_denied(observed, account, mount, owner['uid'], owner['gid']),
               failure_reason='timeout' if case.retained else 'assertion')
    try:
        with MountGuard(str(lifecycle.point), mount, identity.uid) as guard:
            features = observe_file_features(guard, account.pw_uid)
            features['journal'] = {'status': 'inapplicable', 'observation': 'FUSE directory vault has no native journal superblock'}
    except (OSError, ValueError) as error:
        features = {'error_type': type(error).__name__, 'errno': getattr(error, 'errno', None)}
    case.add_evidence('directory-filesystem-features', features)
    case.check('directory-feature-observations-recorded', features.keys() == {'journal', 'copy-on-write', 'acl'})
