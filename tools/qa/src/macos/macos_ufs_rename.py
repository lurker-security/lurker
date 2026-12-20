"""Check same-parent rename and cross-parent move refusal on native UFS2."""

import errno
import hashlib
import os
from pathlib import Path
import stat

from lurker_lab.suites.bundles import load_json
from .macos_backing import macos_ufs2_capabilities
from lurker_lab.suites.planning.catalog import assertion, key_for
from .macos_guardian_case import MacVeraCryptLifecycle
from .macos_guardian_evidence import GUARDIAN_PREFIX, private_session, veracrypt_session
from .macos_image_case import admit_image_case
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.payload_files import payload_file_record
from lurker_lab.common.recipes.pkg_inputs import administrator_file


OPERATION = 'macos-ufs2-rename'
DATA = b'Lurker M04 same-parent UFS2 rename\n'
SOURCE_NAME = 'before-rename'
TARGET_NAME = 'after-rename'
CHECKED_MAGIC = {bytes.fromhex('19015419'), bytes.fromhex('19540119')}
OTHER_PARENT = 'other-parent'
PAYLOAD = 'contents.txt'
SIDECAR = '._' + PAYLOAD


def macos_ufs_rename_recipe(negative=False):
    if type(negative) is not bool:
        raise ValueError('M04 requires an explicit positive or negative route')
    variant = 'cross-parent-refusal' if negative else 'same-parent'
    checks = [assertion('installed-artifact-match'), assertion('native-ufs2-admitted'),
              assertion('native-inventory-readable'), assertion('create-terminal-protocol'), assertion('create-exit', 0),
              assertion('private-vault-created'), assertion('create-left-no-attachment')]
    for label in ('open', 'reopen'):
        checks.extend((assertion(label + '-terminal-protocol'), assertion(label + '-exit', 0),
                       assertion(label + '-ufs2-identified')))
        if negative and label == 'open':
            checks.append(assertion('cross-parent-move-refused'))
        checks.extend((assertion(label + '-renamed-bytes-match'),
                       assertion(label + '-volume-before-close'), assertion(label + '-close-exit', 0),
                       assertion(label + '-released')))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'key': f'macos/M04/veracrypt/ufs2/inner/file/login-user/cli/passphrase/aes/{variant}',
            'host': 'macos', 'id': 'M04', 'suite': 'storage', 'operation': OPERATION,
            'artifact_kind': 'installed', 'timeout_seconds': 600, 'requires': [key_for('macos', 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise', 'cleanup': 'release-owned-storage',
            'parameters': {'backend': 'veracrypt', 'filesystem': 'ufs2', 'size_gb': '0.5', 'image_mib': 512,
                           'volume_encrypted': False, 'negative': negative}, 'assertions': checks}


def read_renamed_file(parent, name, device, limit):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, 'rb') as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_dev != device or info.st_uid != os.getuid()
                or info.st_nlink != 1 or not 0 < info.st_size <= limit):
            raise ValueError('renamed UFS2 file is not an owned bounded regular file')
        data = file.read(limit + 1)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (len(data) != info.st_size or payload_file_record(os.fstat(file.fileno())) != payload_file_record(info)
                or payload_file_record(named) != payload_file_record(info)):
            raise ValueError('renamed UFS2 file changed during its byte observation')
    return data, info


def renamed_payload(mountpoint, device, *, prepare=False):
    root = open_mount_directory(mountpoint)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        if os.fstat(root).st_dev != device:
            raise ValueError('rename payload directory is not on the admitted UFS2 mount')
        if prepare:
            os.mkdir(SOURCE_NAME, mode=0o700, dir_fd=root)
            parent = os.open(SOURCE_NAME, flags, dir_fd=root)
            try:
                before = os.fstat(parent)
                if before.st_dev != device or before.st_uid != os.getuid():
                    raise ValueError('new rename source is not the owned UFS2 directory')
                descriptor = os.open(PAYLOAD, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=parent)
                with os.fdopen(descriptor, 'wb') as file:
                    file.write(DATA)
                    file.flush()
                    os.fsync(file.fileno())
                os.fsync(parent)
                os.rename(SOURCE_NAME, TARGET_NAME, src_dir_fd=root, dst_dir_fd=root)
                after = os.stat(TARGET_NAME, dir_fd=root, follow_symlinks=False)
                if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                    raise ValueError('same-parent directory rename did not preserve its inode')
                os.fsync(root)
            finally:
                os.close(parent)
        names = set(os.listdir(root))
        if TARGET_NAME not in names or SOURCE_NAME in names:
            raise ValueError('same-parent directory rename left the wrong names')
        parent = os.open(TARGET_NAME, flags, dir_fd=root)
        try:
            info = os.fstat(parent)
            if info.st_dev != device or info.st_uid != os.getuid():
                raise ValueError('renamed UFS2 directory does not own its original payload')
            names = set(os.listdir(parent))
            if names not in ({PAYLOAD}, {PAYLOAD, SIDECAR}):
                raise ValueError('renamed UFS2 directory has an unexpected payload inventory')
            data, payload = read_renamed_file(parent, PAYLOAD, device, len(DATA))
            if stat.S_IMODE(payload.st_mode) != 0o600:
                raise ValueError('renamed UFS2 payload differs from its original mode')
            sidecar = None
            if SIDECAR in names:
                companion, _ = read_renamed_file(parent, SIDECAR, device, 1024 * 1024)
                if not companion.startswith(bytes.fromhex('0005160700020000')):
                    raise ValueError('renamed UFS2 companion is not an AppleDouble v2 file')
                sidecar = {'bytes': len(companion), 'sha256': hashlib.sha256(companion).hexdigest()}
            return {'directory_inode': info.st_ino, 'payload_inode': payload.st_ino, 'payload_bytes': len(data),
                    'payload_sha256': hashlib.sha256(data).hexdigest(), 'appledouble': sidecar}
        finally:
            os.close(parent)
    finally:
        os.close(root)


def cross_parent_move(case, mountpoint, device, *, prepare):
    """Attempt one move between two verified directories on the same mount."""
    root = open_mount_directory(mountpoint)
    try:
        if os.fstat(root).st_dev != device:
            raise ValueError('cross-parent directory move lost the original mount')
        if prepare:
            os.mkdir(OTHER_PARENT, mode=0o700, dir_fd=root)
        other = os.open(OTHER_PARENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        try:
            info = os.fstat(other)
            if info.st_dev != device or info.st_uid != os.getuid() or os.listdir(other):
                raise ValueError('cross-parent destination is not the empty owned directory')
            if prepare:
                source = os.stat(TARGET_NAME, dir_fd=root, follow_symlinks=False)
                if not stat.S_ISDIR(source.st_mode) or source.st_dev != device or source.st_uid != os.getuid():
                    raise ValueError('cross-parent source changed before the move')
                error = None
                try:
                    os.rename(TARGET_NAME, TARGET_NAME, src_dir_fd=root, dst_dir_fd=other)
                except OSError as failure:
                    error = failure.errno
                case.add_evidence('cross-parent-move', {'errno': error, 'source_inode': source.st_ino,
                                                       'destination_parent_inode': info.st_ino,
                                                       'target_present': TARGET_NAME in os.listdir(other)})
                case.check('cross-parent-move-refused', error in {errno.EOPNOTSUPP, errno.ENOTSUP})
                os.fsync(other)
                os.fsync(root)
            if os.listdir(other) or not os.path.samestat(info, os.stat(OTHER_PARENT, dir_fd=root, follow_symlinks=False)):
                raise ValueError('cross-parent destination changed')
            return info.st_ino
        finally:
            os.close(other)
    finally:
        os.close(root)


class MacUfsRenameLifecycle(MacVeraCryptLifecycle):
    def __init__(self, case, inputs, state, identity):
        super().__init__(case, inputs, state, identity, 'ufs2')
        prefix = GUARDIAN_PREFIX.parent
        try:
            components = {name: dict(zip(('path', 'sha256'), administrator_file(prefix / name)))
                          for name in ('fuse-ufs', 'ufs2tool')}
            self.driver = components['fuse-ufs']
            native = self.native('native-ufs2-capabilities', [self.driver['path'], '--lurker-capabilities'])
            capabilities = load_json(native)
        except (OSError, ValueError):
            if case.retained:
                case.check('native-ufs2-admitted', False)
            case.block('setup', {'capability': 'host-native-ufs2', 'problem': 'trusted tools unavailable'})
        case.add_evidence('ufs2-driver', {'tools': components, 'capabilities': capabilities})
        if not macos_ufs2_capabilities(capabilities):
            case.block('setup', {'capability': 'host-native-ufs2', 'problem': 'write or directory protocol unavailable'})
        case.check('native-ufs2-admitted', True)

    def observe(self, label, *, cleanup=False):
        if not self.source_unchanged():
            raise ValueError('UFS2 vault changed its original source inode')
        registry = private_session(self.session)
        observed = veracrypt_session(registry, self.source, self.source_identity, self.mountpoint,
                                     'Ufs2', self.mounts(label, cleanup=cleanup))
        if registry['guardian'] is not None:
            raise ValueError('UFS2 was mounted by a different native driver')
        driver = self.native(label + '-driver', ['/bin/ps', '-p', str(observed['pid']), '-o', 'comm='], cleanup=cleanup)
        if driver.decode().strip() != self.driver['path']:
            raise ValueError('mounted UFS2 process differs from its verified driver')
        administrator_file(self.driver['path'], self.driver['sha256'])
        descriptor = os.open(observed['provider'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino) != observed['provider_identity']:
                raise ValueError('opened UFS2 provider differs from its native session')
            magic = os.pread(descriptor, 4, 65536 + 1372)
        finally:
            os.close(descriptor)
        if magic not in CHECKED_MAGIC:
            raise ValueError('native provider does not contain UFS2 superblock magic')
        observed = observed | {'driver': self.driver, 'ufs2_magic': magic.hex()}
        self.case.add_evidence(label + '-ufs2', observed)
        return observed

    def exercise(self, passphrase):
        case = self.case
        self.create_vault(passphrase)
        previous = None
        for label in ('open', 'reopen'):
            self.terminal(label, 'mount', [str(self.source), self.mountpoint], passphrase)
            self.volume = self.observe(label + '-mounted')
            case.check(label + '-ufs2-identified', True)
            device = self.volume['mount_device']
            observation = renamed_payload(self.mountpoint, device, prepare=label == 'open')
            case.add_evidence(label + '-same-parent-rename', observation)
            if case.recipe['parameters']['negative']:
                parent = cross_parent_move(case, self.mountpoint, device, prepare=label == 'open')
                preserved = renamed_payload(self.mountpoint, device)
                case.add_evidence(label + '-after-move', preserved | {'other_parent_inode': parent})
                observation = observation | {'other_parent_inode': parent, 'preserved': preserved == observation}
            case.check(label + '-renamed-bytes-match', observation['payload_sha256'] == hashlib.sha256(DATA).hexdigest()
                       and observation.get('preserved', True) and (previous is None or observation == previous))
            previous = observation
            self.close(label + '-close', label + '-volume-before-close')
            case.check(label + '-released', self.detached(label + '-after-close'))
            self.volume = None


def macos_ufs_rename_case(case, inputs, identity, state):
    negative = case.recipe['parameters']['negative']
    admit_image_case(case, identity, macos_ufs_rename_recipe(negative))
    MacUfsRenameLifecycle(case, inputs, state, identity).run()
