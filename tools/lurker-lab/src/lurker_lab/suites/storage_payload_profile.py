"""Fixed mounted payload profiles and persistent native source-chain facts."""

SQLITE_PROFILES = ('installed-linux-sqlite-v1', 'installed-freebsd-sqlite-v1')


def storage_payload_profile(name):
    profiles = {
        'installed-linux-storage-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        'native-linux-encrypted-control-v1': ('Linux', 'encrypted-controls', '/usr/bin/sudo', 'btrfs', True),
        'installed-freebsd-storage-v1': ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
        'installed-netbsd-storage-v1': ('NetBSD', 'netbsd-storage-fixtures', '/usr/pkg/bin/sudo', 'ffs', False),
        'installed-linux-sqlite-v1': ('Linux', 'storage-fixtures', '/usr/bin/sudo', 'btrfs', False),
        'installed-freebsd-sqlite-v1': ('FreeBSD', 'freebsd-storage-fixtures', '/usr/local/bin/sudo', 'ufs', False),
    }
    if not isinstance(name, str) or name not in profiles:
        raise ValueError('encrypted payload profile is not implemented')
    return dict(zip(('system', 'directory', 'sudo', 'filesystem', 'native_control'), profiles[name]))


def stable_storage_chain(value):
    if not isinstance(value, dict): return None
    if value.get('system') in {'FreeBSD', 'NetBSD'}:
        filesystem = 'ufs2' if value['system'] == 'FreeBSD' else 'ffs'
        if not isinstance(value.get(filesystem), dict) or 'btrfs' in value: return None
        return value
    if value.get('system') not in (None, 'Linux') or not isinstance(value.get('btrfs'), dict) or 'ufs2' in value:
        return None
    return value | {'btrfs': {key: item for key, item in value['btrfs'].items() if key != 'bytes_used'}}
