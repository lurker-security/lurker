"""Fixed mounted payload profiles and persistent native source-chain facts."""

from lurker_lab.suites.dragonfly.dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_FIXTURE_BASE
from lurker_lab.suites.openbsd.openbsd_mount import OPENBSD_FIXTURE_BASE
from lurker_lab.suites.freebsd.freebsd_fuse_filesystem import FREEBSD_MD_FILESYSTEM_MOUNTS
from lurker_lab.suites.freebsd.freebsd_storage_identity import FREEBSD_GELI_FILESYSTEMS
from lurker_lab.suites.linux.linux_storage_identity import stable_linux_filesystem
from lurker_lab.suites.netbsd.netbsd_cgd_chain import CGD_DISKLABEL_MOUNTS
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS
from .storage_commands import TCRYPT_BLOCK_FILESYSTEMS

SQLITE_PROFILES = ('installed-linux-sqlite-v1', 'installed-freebsd-sqlite-v1', 'installed-netbsd-sqlite-v1',
                   'installed-openbsd-sqlite-v1', 'installed-dragonfly-sqlite-v1')
NETBSD_CONFIGURED_CLOSE = 'installed-netbsd-configured-close-v1'
NETBSD_FFS1 = 'installed-netbsd-ufs1-v1'
NETBSD_REBOOT = 'installed-netbsd-reboot-v1'
NETBSD_ZFS_REBOOT = 'installed-netbsd-zfs-reboot-v1'
NETBSD_NTFS = 'installed-netbsd-ntfs-v1'
NETBSD_FAT32 = 'installed-netbsd-fat32-v1'
NETBSD_DISKLABEL_PROFILES = {f'installed-netbsd-{kind}-v1': kind for kind in CGD_DISKLABEL_MOUNTS}
OPENBSD_CONFIGURED_CLOSE = 'installed-openbsd-configured-close-v1'
OPENBSD_FFS1 = 'installed-openbsd-ufs1-v1'
OPENBSD_REBOOT = 'installed-openbsd-reboot-v1'
OPENBSD_EXCHANGE_PROFILES = {f'installed-openbsd-{kind}-v1': kind for kind in OPENBSD_EXCHANGE_TOOLS}
DRAGONFLY_CONFIGURED_CLOSE = 'installed-dragonfly-configured-close-v1'
DRAGONFLY_HAMMER2 = 'installed-dragonfly-hammer2-v1'
DRAGONFLY_REBOOT = 'installed-dragonfly-reboot-v1'
DRAGONFLY_FUSE_PROFILES = {f'installed-dragonfly-{kind}-v1': kind for kind in DRAGONFLY_ENCRYPTED_FUSE}
FREEBSD_KEYFILE = 'installed-freebsd-keyfile-v1'
FREEBSD_UFS1 = 'installed-freebsd-ufs1-v1'
FREEBSD_MD_PROFILES = {f'installed-freebsd-{kind}-v1': kind for kind in FREEBSD_MD_FILESYSTEM_MOUNTS}
LINUX_TCRYPT = 'installed-linux-tcrypt-v1'
LINUX_REBOOT_PROFILES = {
    'luks2': 'installed-linux-reboot-readback-v1',
    'luks1': 'installed-linux-luks1-reboot-v1',
    'tcrypt': 'installed-linux-tcrypt-reboot-v1',
}
LINUX_TCRYPT_UFS1 = 'installed-linux-tcrypt-ufs1-v1'
LINUX_TCRYPT_UFS2 = 'installed-linux-tcrypt-ufs2-v1'
LINUX_TCRYPT_BLOCK = {f'installed-linux-tcrypt-{kind}-v1': kind for kind in TCRYPT_BLOCK_FILESYSTEMS}
LINUX_UFS_PROFILES = {LINUX_TCRYPT_UFS1: 'ufs1', LINUX_TCRYPT_UFS2: 'ufs2', 'installed-linux-ufs1-v1': 'ufs1', 'installed-linux-ufs2-v1': 'ufs2',
                      'installed-linux-luks1-ufs1-v1': 'ufs1', 'installed-linux-luks1-ufs2-v1': 'ufs2'}


def storage_payload_profile(name):
    obsd = OPENBSD_FIXTURE_BASE.rsplit('/', 1)[1]
    dfly = DRAGONFLY_FIXTURE_BASE.rsplit('/', 1)[1]
    profiles = {
        'installed-linux-storage-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        **{profile: ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False)
           for profile in LINUX_REBOOT_PROFILES.values()},
        'installed-linux-luks1-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        LINUX_TCRYPT: ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        LINUX_TCRYPT_UFS1: ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ufs', False),
        LINUX_TCRYPT_UFS2: ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'fuse-ufs', False),
        **{name: ('Linux', 'storage-fixtures', '/usr/bin/sudo', kind, False) for name, kind in LINUX_TCRYPT_BLOCK.items()},
        'installed-linux-luks1-ext4-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ext4', False),
        'installed-linux-luks1-xfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'xfs', False),
        'installed-linux-luks1-ntfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ntfs', False),
        'installed-linux-luks1-fat32-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'fat32', False),
        'installed-linux-luks1-exfat-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'exfat', False),
        'installed-linux-luks1-hammer2-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'hammer2', False),
        'installed-linux-luks1-zfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'zfs', False),
        'installed-linux-luks1-apfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'apfs', False),
        'native-linux-encrypted-control-v1': ('Linux', 'encrypted-controls', '/usr/bin/sudo', 'btrfs', True),
        'installed-freebsd-storage-v1': ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
        FREEBSD_UFS1: ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
        **{name: ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', FREEBSD_MD_FILESYSTEM_MOUNTS[kind], False)
           for name, kind in FREEBSD_MD_PROFILES.items()},
        FREEBSD_KEYFILE: ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
        'installed-netbsd-storage-v1': ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        NETBSD_FFS1: ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        NETBSD_REBOOT: ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        NETBSD_ZFS_REBOOT: ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'zfs', False),
        **{name: ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', CGD_DISKLABEL_MOUNTS[kind], False)
           for name, kind in NETBSD_DISKLABEL_PROFILES.items()},
        NETBSD_CONFIGURED_CLOSE: ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        'installed-openbsd-storage-v1': ('OpenBSD', obsd, '/usr/local/bin/sudo', 'ffs', False),
        OPENBSD_FFS1: ('OpenBSD', obsd, '/usr/local/bin/sudo', 'ffs', False),
        OPENBSD_REBOOT: ('OpenBSD', obsd, '/usr/local/bin/sudo', 'ffs', False),
        **{name: ('OpenBSD', obsd, '/usr/local/bin/sudo', 'fuse', False) for name in OPENBSD_EXCHANGE_PROFILES},
        OPENBSD_CONFIGURED_CLOSE: ('OpenBSD', obsd, '/usr/local/bin/sudo', 'ffs', False),
        'installed-dragonfly-storage-v1': ('DragonFly', dfly, '/usr/local/bin/sudo', 'ufs', False),
        DRAGONFLY_CONFIGURED_CLOSE: ('DragonFly', dfly, '/usr/local/bin/sudo', 'ufs', False),
        DRAGONFLY_HAMMER2: ('DragonFly', dfly, '/usr/local/bin/sudo', 'hammer2', False),
        DRAGONFLY_REBOOT: ('DragonFly', dfly, '/usr/local/bin/sudo', 'ufs', False),
        **{name: ('DragonFly', dfly, '/usr/local/bin/sudo', 'fuse', False) for name in DRAGONFLY_FUSE_PROFILES},
        'installed-linux-sqlite-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        'installed-freebsd-sqlite-v1': ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
        'installed-netbsd-sqlite-v1': ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        'installed-openbsd-sqlite-v1': ('OpenBSD', obsd, '/usr/local/bin/sudo', 'ffs', False),
        'installed-dragonfly-sqlite-v1': ('DragonFly', dfly, '/usr/local/bin/sudo', 'ufs', False),
        'installed-linux-ufs1-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ufs', False),
        'installed-linux-ufs2-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'fuse-ufs', False),
        'installed-linux-luks1-ufs1-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ufs', False),
        'installed-linux-luks1-ufs2-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'fuse-ufs', False),
        'installed-linux-ext4-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ext4', False),
        'installed-linux-xfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'xfs', False),
        'installed-linux-ntfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'ntfs', False),
        'installed-linux-fat32-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'fat32', False),
        'installed-linux-exfat-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'exfat', False),
        'installed-linux-hammer2-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'hammer2', False),
        'installed-linux-zfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'zfs', False),
        'installed-linux-apfs-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'apfs', False),
    }
    if not isinstance(name, str) or name not in profiles:
        raise ValueError('encrypted payload profile is not implemented')
    policy = dict(zip(('system', 'directory', 'sudo', 'filesystem', 'native_control'), profiles[name]))
    for storage_format, profile in LINUX_REBOOT_PROFILES.items():
        if name == profile:
            policy.update(luks_format=storage_format, confirmed_boot=True)
            return policy
    if name in LINUX_UFS_PROFILES:
        policy['ufs'] = LINUX_UFS_PROFILES[name]
    if name.startswith('installed-linux-luks1-'):
        policy['luks_format'] = 'luks1'
    if name in (LINUX_TCRYPT, LINUX_TCRYPT_UFS1, LINUX_TCRYPT_UFS2) or name in LINUX_TCRYPT_BLOCK:
        policy['luks_format'] = 'tcrypt'
    if name == FREEBSD_KEYFILE:
        policy['credential'] = 'keyfile'
    if name in (FREEBSD_UFS1, OPENBSD_FFS1):
        policy['inner_filesystem'] = 'ufs1'
    if name in FREEBSD_MD_PROFILES:
        policy['inner_filesystem'] = FREEBSD_MD_PROFILES[name]
    if name in OPENBSD_EXCHANGE_PROFILES:
        policy['inner_filesystem'] = OPENBSD_EXCHANGE_PROFILES[name]
    if name == NETBSD_FFS1 or name in NETBSD_DISKLABEL_PROFILES:
        policy['inner_filesystem'] = 'ufs1' if name == NETBSD_FFS1 else NETBSD_DISKLABEL_PROFILES[name]
    if name == NETBSD_ZFS_REBOOT:
        policy['inner_filesystem'] = 'zfs'
    if name == DRAGONFLY_HAMMER2:
        policy['inner_filesystem'] = 'hammer2'
    if name in DRAGONFLY_FUSE_PROFILES:
        policy['inner_filesystem'] = DRAGONFLY_FUSE_PROFILES[name]
    if policy['system'] == 'Linux' and policy['filesystem'] in TCRYPT_BLOCK_FILESYSTEMS:
        policy['native_filesystem'] = policy['filesystem']
    if name in (LINUX_TCRYPT_UFS1, LINUX_TCRYPT_UFS2):
        policy['native_filesystem'] = policy['ufs']
    return policy


def stable_storage_chain(value):
    if not isinstance(value, dict): return None
    if value.get('system') == 'DragonFly':
        return value if isinstance(value.get('filesystem'), dict) else None
    if value.get('system') in {'FreeBSD', 'NetBSD', 'OpenBSD'}:
        names = {'FreeBSD': set(FREEBSD_GELI_FILESYSTEMS), 'NetBSD': {'ffs', *CGD_DISKLABEL_MOUNTS},
                 'OpenBSD': {'ffs', *OPENBSD_EXCHANGE_TOOLS}}[value['system']]
        native = names & value.keys()
        if len(native) != 1 or not isinstance(value[next(iter(native))], dict) or 'btrfs' in value:
            return None
        return value
    if value.get('system') not in (None, 'Linux'):
        return None
    native = {'btrfs', 'ufs1', 'ufs2', *TCRYPT_BLOCK_FILESYSTEMS} & value.keys()
    if len(native) != 1:
        return None
    kind = next(iter(native))
    if not isinstance(value[kind], dict):
        return None
    try:
        return value | {kind: stable_linux_filesystem(kind, value[kind])}
    except (KeyError, TypeError, AttributeError):
        return None
