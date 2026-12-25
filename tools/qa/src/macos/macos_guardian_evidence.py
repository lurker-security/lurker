"""Observe the native v2 guardian for one caller-owned regular-file test vault."""

import os
from pathlib import Path
import stat

from lurker_lab.suites.bundles import load_json
from lurker_lab.common.mount_paths import open_mount_directory


GUARDIAN_PREFIX = Path('/usr/local/libexec/lurker-filesystems/native-guardian-v2')
GUARDIAN_TOOLS = ('lklfuse-macfuse', 'mkfs.xfs', 'mkntfs', 'ntfs2btrfs')
GUARDIAN_KIND = {'btrfs': ('NativeGuardianBtrfs', 3), 'xfs': ('NativeGuardianXfs', 2)}


def filesystem_tool(installed, name):
    """Use the app inventory that installed_candidate already verified."""
    member = 'Contents/Helpers/' + name
    record = installed['files'].get(member, {})
    if record.get('mode') not in (0o555, 0o755):
        raise ValueError('Missing or non-executable Mac filesystem helper: ' + name)
    path = Path(installed['path']).parents[2] / member
    return {'path': str(path), 'sha256': record['sha256']}


def guardian_capabilities(value):
    return (isinstance(value, dict) and type(value.get('macos_guardian_protocol')) is int
            and value['macos_guardian_protocol'] == 2 and value.get('regular_source') is True
            and value.get('mapped_source') is False and all(type(value.get(key)) is int and value[key] == 1 for key in
                ('caller_protocol', 'fresh_root_protocol', 'terminal_exit_protocol')))


def mount_record(table, mountpoint):
    needle = ' on ' + mountpoint + ' ('
    rows = [line for line in table.splitlines() if needle in line]
    if len(rows) > 1 or any(not row.endswith(')') for row in rows):
        raise ValueError('native mount table contains an ambiguous mount point')
    return rows[0] if rows else None


def registry_path():
    from ..storage.storage_inventory import runtime_root
    return runtime_root('run') / 'filesystems'


def session_path(source_identity):
    device, inode = source_identity
    return registry_path() / f'session-{device}-{inode}'


def registry_sessions():
    try:
        descriptor = open_mount_directory(str(registry_path()))
    except FileNotFoundError:
        return []
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('guardian registry is not private to the assigned login user')
        names = sorted(name for name in os.listdir(descriptor) if name.startswith('session-'))
        if len(names) > 1024:
            raise ValueError('guardian registry exceeds its session inventory bound')
        return names
    finally:
        os.close(descriptor)


def private_session(path):
    parent = open_mount_directory(str(path))
    try:
        for name in (path.parent, path):
            info = name.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('guardian registry is not private to the assigned login user')
        observed = os.fstat(parent)
        if (info.st_dev, info.st_ino) != (observed.st_dev, observed.st_ino):
            raise ValueError('guardian session directory changed during observation')
        descriptor = os.open('session.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, 'rb') as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= 65536):
                raise ValueError('guardian session record is not a bounded private file')
            return load_json(file.read(65537))
    finally:
        os.close(parent)


def veracrypt_session(record, source, source_id, mountpoint, kind, mounts):
    mounted = mount_record(mounts, mountpoint)
    if not isinstance(record, dict):
        raise ValueError('filesystem session record is not structured metadata')
    if (record.get('apple') is not False
            or record.get('source') != str(source) or (record.get('source_dev'), record.get('source_ino')) != source_id
            or record.get('mountpoint') != mountpoint or record.get('kind') != kind
            or record.get('readonly') is not False or record.get('vm_protocol') is not None
            or mounted is None or mounted != record.get('mount_identity')
            or ' on ' + mountpoint + ' (macfuse,' not in mounted
            or 'read-only' in mounted):
        raise ValueError('owned vault did not use the admitted host-native macFUSE mount')
    pid, mount_device = record.get('pid'), record.get('mount_dev')
    if type(pid) is not int or pid <= 1 or type(mount_device) is not int or mount_device <= 0 or mount_device == source_id[0]:
        raise ValueError('guardian does not identify a distinct native process and filesystem')
    image = Path(record['image'])
    provider_mount = mount_record(mounts, str(image.parent))
    if (not image.is_absolute() or image == source or image.parent == Path('/')
            or provider_mount is None or record.get('auxiliary_mount') != provider_mount):
        raise ValueError('guardian lacks its independently mounted VeraCrypt plaintext provider')
    image_stat = image.lstat()
    if (not stat.S_ISREG(image_stat.st_mode) or (image_stat.st_dev, image_stat.st_ino) !=
            (record['image_dev'], record['image_ino']) or image_stat.st_dev == source_id[0]):
        raise ValueError('VeraCrypt plaintext provider differs from the guardian claim')
    descriptor = open_mount_directory(mountpoint)
    try:
        if os.fstat(descriptor).st_dev != mount_device or os.fstatvfs(descriptor).f_flag & os.ST_RDONLY:
            raise ValueError('held descriptor differs from the writable guardian mount')
    finally:
        os.close(descriptor)
    return {'source': str(source), 'source_identity': source_id, 'mountpoint': mountpoint, 'mount_device': mount_device,
            'native_mount': mounted, 'provider': str(image), 'provider_identity': (image_stat.st_dev, image_stat.st_ino),
            'provider_bytes': image_stat.st_size, 'pid': pid}


def guardian_session(record, source, source_id, mountpoint, filesystem, driver, mounts):
    observed = veracrypt_session(record, source, source_id, mountpoint, GUARDIAN_KIND[filesystem][0], mounts)
    lease = record.get('guardian')
    if (not isinstance(lease, dict) or lease.get('driver') != driver['path'] or lease.get('sha256') != driver['sha256']
            or lease.get('crypto_closed') is not False
            or not observed['native_mount'].startswith('native-lkl-' + filesystem + ' on ' + mountpoint + ' (macfuse,')):
        raise ValueError('macFUSE session does not use the admitted native guardian')
    return observed | {'filesystem': filesystem, 'driver': driver}


def guardian_ready(frame, evidence, uid):
    def number(offset, width=8):
        return int.from_bytes(frame[offset:offset + width], 'big')

    if (len(frame) != 512 or frame[:8] != b'LFG2\0\x02\0\x20' or number(8, 4) != 512
            or number(12, 2) != 2 or number(14, 2) != 0 or number(20, 4) != 0 or number(300, 4) != 0
            or number(104) != uid or number(112) != evidence['pid'] or number(208, 4) != 1
            or number(212, 4) != GUARDIAN_KIND[evidence['filesystem']][1]
            or (number(176), number(184)) != evidence['provider_identity'] or number(192) != evidence['provider_bytes']
            or frame[248:280].hex() != evidence['driver']['sha256']):
        raise ValueError('live guardian reply did not bind the assigned login, driver and provider')
    return {'state': 'ready', 'pid': evidence['pid'], 'fsid': [number(216), number(224)],
            'filesystem': evidence['filesystem'], 'provider_bytes': evidence['provider_bytes']}


def verified_macos_fuse_mount(probe, volume, mountpoint):
    mount = probe.read_mount(mountpoint)
    if (mount['filesystem'] != 'macfuse' or mount['readonly'] is not False
            or mount['root']['device'] != volume['mount_device']
            or not volume['native_mount'].startswith(mount['source'] + ' on ' + mountpoint + ' (')):
        raise ValueError('the payload descriptor does not hold the verified Mac VeraCrypt mount')
    return mount
