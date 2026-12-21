"""Check installed login-user LUKS and VeraCrypt file vaults on Linux."""

import ctypes
import os
from pathlib import Path
import platform
import resource
import secrets
import stat
import struct
import uuid

from lurker_lab.suites.planning.catalog import LINUX, assertion, key_for
from lurker_lab.suites.directories.directory_payload import directory_payload_actions
from lurker_lab.suites.directories.directory_payload_case import execute_directory_payload
from lurker_lab.suites.storage.fat32_identity import decode_fat32_boot_sector
from .linux_btrfs_features import observe_file_features
from .linux_directory_access import observe_unrelated_directory_access
from .linux_exfat_identity import decode_exfat_boot_sector
from .linux_ext4_identity import decode_ext4_superblock
from .linux_guard import administrator_python, root_path
from .linux_loop_identity import storage_source_record
from .linux_luks1_profile import read_luks1_profile
from .linux_luks2_profile import read_luks2_profile
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .linux_plain_btrfs import FORMATTERS, plain_tool
from .linux_process_fds import linux_fdinfo
from .linux_userspace_mount import PROVIDERS
from .linux_userspace_veracrypt import UserspaceVault, run_user_vault
from .linux_xfs_identity import decode_xfs_superblock
from lurker_lab.common.mount_paths import open_mount_directory
from lurker_lab.suites.storage.mounted_identity import MountGuard, linux_mount_identity
from .opensuse_ufs2_access import unrelated_access_denied, unrelated_account
from lurker_lab.suites.storage.payload_spec import storage_sources
from lurker_lab.suites.storage.storage_case_inputs import prepare_storage_case_inputs


OPERATION = 'linux-userspace-veracrypt-file'
PHASES = ('write', 'append', 'verify')
RAW_BYTES = PROVIDERS['veracrypt'].raw_bytes


def linux_userspace_file_recipe(host, filesystem, backend='veracrypt'):
    if host not in LINUX or filesystem not in FILESYSTEM_READERS or backend not in PROVIDERS:
        raise ValueError('Select a supported Linux login-user vault and filesystem')
    names = ('installed-artifact-match', 'pinned-inputs-match', 'native-inventory-readable')
    checks = [assertion(name) for name in names]
    checks.extend((assertion('create-terminal-protocol'), assertion('create-exit', 0), assertion('created-source-owned')))
    if backend != 'veracrypt':
        checks.append(assertion('created-luks-profile'))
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
            'key': f'{host}/V01/{backend}/{filesystem}/inner/file/login-user/cli/passphrase/aes/default',
            'artifact_kind': 'installed', 'timeout_seconds': 1800, 'requires': [key_for(host, 'B05')],
            'fixture': 'private-files', 'privilege': 'login-user', 'phase': 'exercise',
            'cleanup': 'release-owned-storage',
            'parameters': {'inputs': storage_sources(), 'filesystem': filesystem, 'backend': backend},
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


FILESYSTEM_READERS = {'btrfs': (65536, 4096, decode_raw_btrfs), 'ext4': (1024, 1024, decode_ext4_superblock),
                      'xfs': (0, 512, decode_xfs_superblock), 'exfat': (0, 512, decode_exfat_boot_sector),
                      'ntfs': (0, 512, decode_ntfs_boot_sector), 'fat32': (0, 512, decode_fat32_boot_sector)}


def missing_luks_capability():
    """Check the native worker limits before the first password prompt."""
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.sysconf('SC_PAGESIZE') != 4096:
        return 'x86-64-4k-pages'
    limit, _ = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    if limit != resource.RLIM_INFINITY and limit < 260 * 1024:
        return 'lockable-memory-260-kib'
    # Query the ABI version only. The syscall number is for Linux x86-64.
    libc = ctypes.CDLL(None)
    libc.syscall.restype = ctypes.c_long
    if libc.syscall(444, None, ctypes.c_size_t(0), 1) < 3:  # LANDLOCK_CREATE_RULESET_VERSION
        return 'landlock-abi-3'
    if libc.prctl(21, 0, 0, 0, 0) < 0:  # PR_GET_SECCOMP
        return 'seccomp'
    return None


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


class UserspaceFile(UserspaceVault):
    def __init__(self, case, inputs, identity, state):
        super().__init__(case, inputs, identity, state, backend=case.recipe['parameters']['backend'])
        self.point = self.target
        self.filesystem_name = case.recipe['parameters']['filesystem']
        self.source = case.work / 'home/container/image'
        self.source.parent.mkdir(mode=0o700)
        formatter = 'mkfs.fat' if self.filesystem_name == 'fat32' else FORMATTERS[self.filesystem_name][0]
        tools = [formatter, 'fusermount3']
        if self.provider.transport == 'lurker-luks':
            missing = missing_luks_capability()
            if missing:
                case.block('setup', {'capability': missing})
            tools.append('cryptsetup')
        for name in tools:
            try:
                plain_tool(name)
            except (OSError, ValueError) as error:
                case.block('setup', {'capability': 'tool.' + name, 'problem': str(error)})
        try:
            self.account = unrelated_account()
            self.sudo = str(root_path(Path(identity.sudo).resolve(strict=True)))
            self.admin = administrator_python()
        except (OSError, KeyError, ValueError) as error:
            case.block('setup', {'capability': 'unrelated-account', 'problem': str(error)})

    def payload_request(self, phase, mount):
        return {'schema': 1, 'phase': phase, 'work': str(self.case.work), 'mount': mount}

    def luks_profile(self):
        read = {'luks1': read_luks1_profile, 'luks2': read_luks2_profile}[self.provider.method]
        descriptor = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if storage_source_record(os.fstat(descriptor)) != self.original:
                raise ValueError('The LUKS file changed before the header check')
            profile = read(descriptor, cipher='aes')
            if self.source_record() != self.original:
                raise ValueError('The LUKS file changed during the header check')
        finally:
            os.close(descriptor)
        self.case.add_evidence('luks-profile', profile)
        self.case.check('created-luks-profile', profile['format'] == self.provider.method
                        and profile['payload_bytes'] == self.provider.raw_bytes)
        return profile['sector_bytes']

    def filesystem(self):
        raw = self.session['raw_directory']
        directory = open_mount_directory(str(raw))
        try:
            mount = linux_mount_identity(str(raw), directory)
            if (mount['mount_id'] != str(self.session['raw_mount_id']) or mount['filesystem'] != 'fuse.' + self.provider.transport
                    or mount['source'] != self.provider.transport
                    or mount['readonly'] or mount['namespace'] != self.before['mount_namespace']):
                raise ValueError('Decrypted image is outside the original native FUSE mount')
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open('volume', flags, dir_fd=directory)
            try:
                info = os.fstat(descriptor)
                with Path('/proc/self/fdinfo', str(descriptor)).open('rb') as stream:
                    identity = linux_fdinfo(stream.read(16385), info.st_ino)
                if (not stat.S_ISREG(info.st_mode) or info.st_size != self.provider.raw_bytes
                        or info.st_dev != mount['root']['device'] or identity['mount_id'] != self.session['raw_mount_id']):
                    raise ValueError('The decrypted file does not provide the original data extent')
                offset, length, decode = FILESYSTEM_READERS[self.filesystem_name]
                observed = decode(os.pread(descriptor, length, offset), info.st_size)
                unit = observed['block_bytes'] if self.filesystem_name == 'ext4' else observed['sector_bytes']
                if observed['filesystem'] != self.filesystem_name or unit % self.sector_bytes:
                    raise ValueError('The filesystem does not match the vault type or sector size')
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
        self.sector_bytes = self.luks_profile() if self.provider.transport == 'lurker-luks' else 512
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
    parameters = case.recipe['parameters']
    expected = linux_userspace_file_recipe(identity.host_id, parameters['filesystem'], parameters['backend'])
    if (identity.system != 'Linux' or platform.system() != 'Linux' or not 0 < os.getuid() == os.geteuid() == identity.uid
            or case.recipe != expected or case.planned['key'] != expected['key'] or case.retained):
        raise ValueError('The vault requires the original Linux login-user recipe')
    lifecycle = UserspaceFile(case, inputs, identity, state)
    prepare_storage_case_inputs(case, archive)
    run_user_vault(lifecycle)
