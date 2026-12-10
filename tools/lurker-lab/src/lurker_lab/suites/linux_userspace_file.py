"""Check the installed login-user VeraCrypt file lifecycle."""

import os
from pathlib import Path
import platform
import secrets
import stat
import struct
import uuid

from .catalog import LINUX, assertion, key_for
from .directory_payload import directory_payload_actions
from .directory_payload_case import execute_directory_payload
from .linux_btrfs_features import observe_file_features
from .linux_directory_access import observe_unrelated_directory_access
from .linux_exfat_identity import decode_exfat_boot_sector
from .linux_ext4_identity import decode_ext4_superblock
from .linux_guard import administrator_python, root_path
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .linux_plain_btrfs import FORMATTERS, plain_tool
from .linux_process_fds import linux_fdinfo
from .linux_userspace_veracrypt import IMAGE_BYTES, UserspaceVeraCrypt, run_user_veracrypt
from .linux_xfs_identity import decode_xfs_superblock
from .mount_paths import open_mount_directory
from .mounted_identity import MountGuard, linux_mount_identity
from .opensuse_ufs2_access import unrelated_access_denied, unrelated_account
from .payload_spec import storage_sources
from .storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-userspace-veracrypt-file'
PHASES = ('write', 'append', 'verify')
RAW_BYTES = IMAGE_BYTES - 2 * (128 * 1024)


def linux_userspace_file_recipe(host, filesystem):
    if host not in LINUX or filesystem not in FILESYSTEM_READERS:
        raise ValueError('Login-user VeraCrypt lifecycle requires an admitted Linux filesystem')
    names = ('installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable')
    checks = [assertion(name) for name in names]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned')))
    for phase in PHASES:
        checks.extend((assertion(phase + '-terminal-protocol'), assertion(phase + '-exit', 0),
                       assertion(phase + '-filesystem-match')))
        checks.extend(assertion(phase + '-payload-' + name) for name in directory_payload_actions(phase))
        if phase == 'write':
            checks.extend(assertion('namespace-payload-' + name) for name in directory_payload_actions('namespace'))
        if phase == 'verify':
            checks.extend(assertion(name) for name in ('owner-access', 'unrelated-access-denied', 'filesystem-features-recorded'))
        checks.extend((assertion(phase + '-source-stable'), assertion(phase + '-close-exit', 0),
                       assertion(phase + '-resources-released')))
    checks.append(assertion('cleanup-complete'))
    return {'schema': 1, 'id': 'V01', 'host': host, 'suite': 'storage', 'operation': OPERATION,
            'key': f'{host}/V01/veracrypt/{filesystem}/inner/file/login-user/cli/passphrase/aes/default',
            'artifact_kind': 'installed', 'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise',
            'cleanup': 'release-owned-storage', 'parameters': {'inputs': storage_sources(), 'filesystem': filesystem},
            'assertions': checks}


def decode_raw_btrfs(packet, raw_bytes):
    # https://btrfs.readthedocs.io/en/stable/dev/On-disk-format.html#superblock
    if len(packet) != 4096 or packet[0x40:0x48] != b'_BHRfS_M':
        raise ValueError('The decrypted image has no primary Btrfs superblock')
    fsid = uuid.UUID(bytes=packet[0x20:0x30])
    location = struct.unpack_from('<Q', packet, 0x30)[0]
    volume, used, _, devices, sector, node = struct.unpack_from('<QQQQII', packet, 0x70)
    page_sizes = {4096, 8192, 16384, 32768, 65536}
    if (not fsid.int or location != 65536 or devices != 1 or sector not in page_sizes or node not in page_sizes
            or node < sector or not 16 * 1024**2 <= volume <= raw_bytes or volume % sector or not 0 < used <= volume):
        raise ValueError('The decrypted Btrfs identity or single-device geometry differs from the fixture')
    return {'filesystem': 'btrfs', 'uuid': str(fsid), 'volume_bytes': volume, 'devices': devices,
            'sector_bytes': sector, 'node_bytes': node}


def decode_fat32_boot_sector(packet, raw_bytes):
    # Microsoft EFI FAT32 File System Specification, version 1.03.
    if len(packet) != 512 or packet[510:] != b'\x55\xaa' or packet[82:90] != b'FAT32   ':
        raise ValueError('The decrypted image has no FAT32 boot sector')
    sector, per_cluster, reserved, fat_count, root_entries, small_total, _, small_fat = struct.unpack_from(
        '<HBHBHHBH', packet, 11)
    total, fat_sectors, _, version, root = struct.unpack_from('<IIHHI', packet, 32)
    if (sector not in {512, 1024, 2048, 4096} or per_cluster not in {1, 2, 4, 8, 16, 32, 64, 128}
            or reserved == 0 or fat_count not in {1, 2} or root_entries or small_total or small_fat or version
            or fat_sectors == 0 or total * sector > raw_bytes or packet[66] != 0x29):
        raise ValueError('The decrypted FAT32 volume geometry differs from the admitted data extent')
    clusters = (total - reserved - fat_count * fat_sectors) // per_cluster
    if not 65525 <= clusters <= 0x0fffffed or not 2 <= root <= clusters + 1 or fat_sectors * sector < 4 * (clusters + 2):
        raise ValueError('The decrypted FAT32 allocation tables or root cluster are invalid')
    return {'filesystem': 'fat32', 'filesystem_id': f'{struct.unpack_from("<I", packet, 67)[0]:08x}',
            'filesystem_bytes': total * sector, 'sector_bytes': sector, 'cluster_bytes': sector * per_cluster,
            'fat_count': fat_count, 'fat_sectors': fat_sectors, 'root_cluster': root}


FILESYSTEM_READERS = {'btrfs': (65536, 4096, decode_raw_btrfs), 'ext4': (1024, 1024, decode_ext4_superblock),
                      'xfs': (0, 512, decode_xfs_superblock), 'exfat': (0, 512, decode_exfat_boot_sector),
                      'ntfs': (0, 512, decode_ntfs_boot_sector), 'fat32': (0, 512, decode_fat32_boot_sector)}


def journal_observation(filesystem):
    if filesystem['filesystem'] == 'btrfs':
        return {'status': 'inapplicable', 'observation': 'Btrfs tree log', 'filesystem_uuid': filesystem['uuid']}
    if filesystem['filesystem'] == 'xfs':
        return {'status': 'supported', 'observation': 'XFS superblock log geometry',
                'filesystem_uuid': filesystem['filesystem_id'], 'log_blocks': filesystem['log_blocks'],
                'internal_log': filesystem['internal_log']}
    if filesystem['filesystem'] == 'exfat':
        return {'status': 'unsupported', 'observation': 'exFAT single-FAT profile',
                'filesystem_id': filesystem['filesystem_id'], 'fat_count': filesystem['fat_count']}
    if filesystem['filesystem'] == 'fat32':
        return {'status': 'unsupported', 'observation': 'FAT32 allocation tables',
                'filesystem_id': filesystem['filesystem_id'], 'fat_count': filesystem['fat_count']}
    if filesystem['filesystem'] == 'ntfs':
        return {'status': 'unknown', 'observation': 'NTFS boot sector does not report journal state',
                'filesystem_id': filesystem['filesystem_id']}
    return {'status': 'supported' if filesystem['has_journal'] else 'unsupported',
            'observation': 'ext4 superblock HAS_JOURNAL', 'filesystem_uuid': filesystem['filesystem_id']}


class UserspaceFile(UserspaceVeraCrypt):
    def __init__(self, case, inputs, identity, state):
        super().__init__(case, inputs, identity, state)
        self.point = self.target
        self.filesystem_name = case.recipe['parameters']['filesystem']
        self.source = case.work / 'home/container/image'
        self.source.parent.mkdir(mode=0o700)
        formatter = 'mkfs.fat' if self.filesystem_name == 'fat32' else FORMATTERS[self.filesystem_name][0]
        try:
            plain_tool(formatter)
        except (OSError, ValueError) as error:
            case.block('setup', {'capability': 'tool.' + formatter, 'problem': str(error)})
        try:
            self.account = unrelated_account()
            self.sudo = str(root_path(Path(identity.sudo).resolve(strict=True)))
            self.admin = administrator_python()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'work': str(self.case.work), 'mount': mount}

    def filesystem(self):
        [session] = self.runtime.glob('volume-*/session.json')
        raw = session.parent / 'raw/.veracrypt_aux_mnt1'
        directory = open_mount_directory(str(raw))
        try:
            mount = linux_mount_identity(str(raw), directory)
            if (mount['mount_id'] != str(self.raw_mount_id) or not mount['filesystem'].startswith('fuse')
                    or mount['readonly'] or mount['namespace'] != self.before['mount_namespace']):
                raise ValueError('Decrypted image is outside the original native FUSE mount')
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open('volume', flags, dir_fd=directory)
            try:
                info = os.fstat(descriptor)
                with Path('/proc/self/fdinfo', str(descriptor)).open('rb') as stream:
                    identity = linux_fdinfo(stream.read(16385), info.st_ino)
                if (not stat.S_ISREG(info.st_mode) or info.st_size != RAW_BYTES or info.st_dev != mount['root']['device']
                        or identity['mount_id'] != self.raw_mount_id):
                    raise ValueError('The decrypted file does not provide the original VeraCrypt data extent')
                offset, length, decode = FILESYSTEM_READERS[self.filesystem_name]
                observed = decode(os.pread(descriptor, length, offset), info.st_size)
                if (not os.path.samestat(info, os.stat('volume', dir_fd=directory, follow_symlinks=False))
                        or linux_mount_identity(str(raw), directory) != mount):
                    raise ValueError('The decrypted file changed during its filesystem observation')
                return observed
            finally:
                os.close(descriptor)
        finally:
            os.close(directory)

    def access(self, mount, filesystem):
        case = self.case
        uid, gid, root = self.identity.uid, os.getgid(), mount['root']
        case.add_evidence('owner-credentials', {'uid': uid, 'gid': gid, 'root': root})
        case.check('owner-access', (root['uid'], root['gid'], root['mode']) == (uid, gid, 0o40700))
        unrelated = observe_unrelated_directory_access(self, self.account)
        case.add_evidence('unrelated-credentials', {'observed': unrelated})
        case.check('unrelated-access-denied', unrelated_access_denied(unrelated, self.account, mount, uid, gid),
                   failure_reason='timeout' if case.retained else 'assertion')
        with MountGuard(str(self.target), mount, uid) as guard:
            features = observe_file_features(guard, self.account.pw_uid)
            features['journal'] = journal_observation(filesystem)
        case.add_evidence('filesystem-features', features)
        case.check('filesystem-features-recorded', features.keys() == {'journal', 'copy-on-write', 'acl'})

    def exercise(self):
        case = self.case
        secret = secrets.token_urlsafe(24).encode('ascii')
        self.create(secret)
        original = None
        for phase in PHASES:
            opened = self.terminal(phase, 'mount', [self.source, self.target], secret)
            case.check(phase + '-exit', opened['exit'])
            mount = self.observe(phase)
            filesystem = self.filesystem()
            case.add_evidence(phase + '-filesystem', filesystem)
            case.check(phase + '-filesystem-match', original is None or original == filesystem)
            original = filesystem
            execute_directory_payload(self, phase, mount)
            if phase == 'write':
                execute_directory_payload(self, 'namespace', mount)
            if phase == 'verify':
                self.access(mount, filesystem)
            case.check(phase + '-source-stable', self.observe(phase + '-before-close') == mount and self.filesystem() == filesystem)
            case.command(phase + '-close-exit', self.argv('unmount', [self.target]), case.work, self.environment)
            case.check(phase + '-resources-released', self.released(phase + '-closed'))


def linux_userspace_file_case(case, inputs, identity, state, archive):
    expected = linux_userspace_file_recipe(identity.host_id, case.recipe['parameters']['filesystem'])
    if (identity.system != 'Linux' or platform.system() != 'Linux' or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key'] or case.retained):
        raise ValueError('VeraCrypt lifecycle requires the original Linux login-user recipe')
    lifecycle = UserspaceFile(case, inputs, identity, state)
    prepare_storage_case_inputs(case, archive)
    run_user_veracrypt(lifecycle)
