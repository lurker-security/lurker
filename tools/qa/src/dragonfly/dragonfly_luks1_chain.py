"""Bind a DragonFly LUKS1 file to its native filesystem."""

import os
from pathlib import Path
import re
import stat

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .dragonfly_mapper_identity import dragonfly_luks1_mappers
from .dragonfly_mount import DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_FUSE_LABEL_PREFIX, DRAGONFLY_LUKS1_MOUNTS
from .dragonfly_plain_fuse import dragonfly_fuse_volume_identity, verify_dragonfly_plain_fuse_label
from .dragonfly_ufs1_identity import dragonfly_ufs1_identity
from .dragonfly_vnode_identity import dragonfly_vnode_identity
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.suites.packages.pkg_guard import root_path


def dragonfly_owned_sessions(claim):
    directory = Path('/var/run/lurker-run/0/bsd')
    if not os.path.lexists(directory):
        return []
    registry = root_path(directory, True)
    if stat.S_IMODE(registry.stat().st_mode) != 0o700:
        raise ValueError('DragonFly session directory is not private')
    sessions = []
    names = list(registry.glob('*.json'))
    if len(names) > 4096:
        raise ValueError('DragonFly session inventory exceeds its bound')
    for path in names:
        record = load_json(bounded_regular_file(root_path(path, single=True), 1024**2))
        mounted = record.get('mounted') or {}
        if (claim['image'] in {record.get('source'), record.get('create_target')}
                or claim['mountpoint'] in {mounted.get('target'), record.get('intended_mountpoint')}):
            sessions.append((path.stem, record))
    return sessions


def dragonfly_luks1_session(claim, mount, name, session):
    if re.fullmatch(r'[0-9]{1,24}-[0-9]{1,24}-[0-9]{1,24}', name) is None or session.get('id') != name:
        raise ValueError('DragonFly LUKS1 session has an invalid native identifier')
    source = claim['source']
    suffix = name.replace('-', '_')
    crypt = '/dev/mapper/lurker_luks1_' + suffix
    linear = '/dev/mapper/lurker_linear_' + suffix
    filesystem = session.get('mounted') or {}
    fsid = filesystem.get('fsid')
    inner = claim.get('filesystem', 'ufs1')
    native_type, _ = DRAGONFLY_LUKS1_MOUNTS[inner]
    source_path = dragonfly_luks1_mount_source(crypt, inner)
    if (session.get('version') != 1 or session.get('backend') != 'luks1' or session.get('physical') is not None
            or session.get('source') != claim['image'] or session.get('readonly') is not False
            or session.get('identity') != {'dev': source['device'], 'ino': source['inode']}
            or session.get('mapped') != crypt or not isinstance(fsid, list) or len(fsid) != 8
            or any(type(byte) is not int or not 0 <= byte <= 255 for byte in fsid)
            or filesystem != {'source': source_path, 'target': claim['mountpoint'], 'filesystem': native_type,
                              'readonly': False, 'fsid': fsid}
            or mount['source'] != source_path or mount['mount_id'] != 'fsid:' + bytes(fsid).hex()):
        raise ValueError('DragonFly original LUKS1 session differs from the caller mount')
    return crypt, linear


def dragonfly_luks1_mount_source(mapped, filesystem):
    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        return DRAGONFLY_FUSE_LABEL_PREFIX + Path(mapped).name
    return mapped + DRAGONFLY_LUKS1_MOUNTS[filesystem][1]


def dragonfly_storage_read(query, argv):
    root_path(argv[0])
    result = query(argv)
    if result['exit'] != 0 or result['stderr']:
        raise ValueError('DragonFly native storage observation is unavailable')
    return result['stdout']


def dragonfly_live_mount(claim, expected, query):
    native_type, _ = DRAGONFLY_LUKS1_MOUNTS[claim.get('filesystem', 'ufs1')]
    if (expected['system'] != 'DragonFly' or expected['mountpoint'] != claim['mountpoint']
            or expected['filesystem'] != native_type or expected['readonly'] is not False
            or expected['fsid_authority'] not in {'descriptor', 'cached-device-match', 'administrator'}
            or expected['root']['uid'] != claim['lock']['uid']):
        raise ValueError('DragonFly LUKS1 requires its held writable caller mount')
    mounts = parse_mounts(dragonfly_storage_read(query, ['/sbin/mount', '-p']))
    source, target = expected['source'], expected['mountpoint']
    [row] = [item for item in mounts if mount_unescape(item['target']) == target
             or mount_unescape(item['source']) == source]
    if (mount_unescape(row['target']) != target or mount_unescape(row['source']) != source
            or row['type'] != native_type or set(row['flags']) & {'rw', 'ro'} != {'rw'}):
        raise ValueError('DragonFly native mount table differs from the caller mount')
    descriptor = open_mount_directory(target)
    try:
        if mount_root_metadata(os.fstat(descriptor)) != expected['root']:
            raise ValueError('DragonFly mounted directory differs from the caller descriptor')
    finally:
        os.close(descriptor)
    return row


def dragonfly_mapper_node(value):
    node = Path(value)
    info = node.stat()
    if (not node.resolve(strict=True).is_relative_to('/dev') or not stat.S_ISCHR(info.st_mode)
            or info.st_uid != 0 or info.st_rdev <= 0):
        raise ValueError('DragonFly mapper is not its native administrator character device')
    return {'path': value, 'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev}


def dragonfly_hammer2_luks1_identity(target, size, query):
    import uuid

    facts = {'system': 'DragonFly', 'filesystem': 'hammer2', 'bytes': size}
    for field, command in (('pfs_fsid', 'pfs-fsid'), ('cluster_uuid', 'pfs-clid')):
        value = dragonfly_storage_read(query, ['/sbin/hammer2', '-s', target, command, 'DATA']).strip()
        parsed = uuid.UUID(value)
        if not parsed.int or str(parsed) != value:
            raise ValueError('DragonFly LUKS1 requires a canonical HAMMER2 DATA identity')
        facts[field] = value
    return facts


def dragonfly_encrypted_fuse_identity(mapped, filesystem, size):
    label = Path(DRAGONFLY_FUSE_LABEL_PREFIX + Path(mapped).name)
    root_path(label.parent, True)
    verify_dragonfly_plain_fuse_label(label)
    device = Path(mapped).resolve(strict=True)
    if not device.is_relative_to('/dev'):
        raise ValueError('DragonFly FUSE mapper resolves outside the native device directory')
    volume = dragonfly_fuse_volume_identity(device, filesystem, size, round_ext4=True)
    verify_dragonfly_plain_fuse_label(label)
    return volume | {'system': 'DragonFly', 'filesystem': filesystem, 'bytes': size}


def observe_dragonfly_luks1(claim, mount, query, *, boot=None):
    [(name, session)] = dragonfly_owned_sessions(claim)
    crypt, linear = dragonfly_luks1_session(claim, mount, name, session)
    live = dragonfly_live_mount(claim, mount, query)
    layer = session['dragonfly_layer']
    metadata = str(root_path('/var/run/lurker-run/0/bsd/' + name + '.luks1-metadata', single=True))
    original_vnode = dragonfly_vnode_identity(session['backing'], claim['image'], allow_retired_duplicate=True)
    metadata_vnode = dragonfly_vnode_identity(layer['backing'], metadata)
    for observed, identity in ((original_vnode, session['identity']), (metadata_vnode, layer['identity'])):
        if (observed['device'], observed['inode']) != (identity['dev'], identity['ino']):
            raise ValueError('DragonFly vnode belongs to a different source or metadata file')
    linear_node, crypt_node = map(dragonfly_mapper_node, (linear, crypt))

    def mapper_readings(path):
        return {action: dragonfly_storage_read(query, ['/sbin/dmsetup', action, Path(path).name]).strip()
                for action in ('deps', 'status')}

    profile = claim['profile']
    mappings = dragonfly_luks1_mappers(mapper_readings(linear), mapper_readings(crypt), original_device=original_vnode['rdev'],
                                     metadata_vnode=metadata_vnode['rdev'], linear_device=linear_node['rdev'],
                                     payload_offset=profile['payload_offset'], payload_bytes=profile['payload_bytes'])
    inner = claim.get('filesystem', 'ufs1')
    if inner == 'hammer2':
        filesystem = dragonfly_hammer2_luks1_identity(claim['mountpoint'], profile['payload_bytes'], query)
    elif inner in DRAGONFLY_ENCRYPTED_FUSE:
        filesystem = dragonfly_encrypted_fuse_identity(crypt, inner, profile['payload_bytes'])
    else:
        filesystem = dragonfly_ufs1_identity(dragonfly_storage_read(query, ['/sbin/dumpfs', crypt]), profile['payload_bytes'])
        if filesystem['mount_id'] != mount['mount_id']:
            raise ValueError('DragonFly LUKS1 UFS1 filesystem ID differs from the caller mount')
    if (layer['metadata_sectors'] * 512 != profile['payload_offset']
            or layer['total_sectors'] * 512 != claim['source']['bytes']
            or dragonfly_live_mount(claim, mount, query) != live or dragonfly_owned_sessions(claim) != [(name, session)]
            or dragonfly_mapper_node(linear) != linear_node or dragonfly_mapper_node(crypt) != crypt_node):
        raise ValueError('DragonFly source chain or filesystem changed during observation')
    return {'system': 'DragonFly', 'boot': boot or claim['lock']['boot'], 'image': claim['image'], 'source': claim['source'],
            'profile': profile, 'mount': mount, 'filesystem': filesystem, 'session': name, 'mappings': mappings,
            'linear': linear_node, 'crypt': crypt_node, 'vnode': original_vnode, 'metadata_vnode': metadata_vnode}


def dragonfly_chain_matches(chain, claim, boot):
    try:
        source, mount, profile, filesystem = (chain[key] for key in ('source', 'mount', 'profile', 'filesystem'))
        vnode, metadata, linear, crypt = (chain[key] for key in ('vnode', 'metadata_vnode', 'linear', 'crypt'))
        mappings = chain['mappings']
        cipher = claim.get('profile_cipher', 'aes')
        inner = claim.get('filesystem', 'ufs1')
        native_type, _ = DRAGONFLY_LUKS1_MOUNTS[inner]
        if inner == 'ufs1':
            matches_volume = filesystem['mount_id'] == mount['mount_id']
        elif inner == 'hammer2':
            matches_volume = all(re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', filesystem[key])
                                 and int(filesystem[key].replace('-', ''), 16) for key in ('pfs_fsid', 'cluster_uuid'))
        else:
            pattern = {'ext4': r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',
                       'exfat': r'[a-f0-9]{8}', 'ntfs': r'[a-f0-9]{16}'}[inner]
            matches_volume = (re.fullmatch(pattern, filesystem['filesystem_id']) is not None
                              and int(filesystem['filesystem_id'].replace('-', ''), 16) != 0
                              and 0 < filesystem['filesystem_bytes'] <= profile['payload_bytes'])
        return (chain['system'] == mount['system'] == filesystem['system'] == 'DragonFly' and chain['boot'] == boot
                and chain['image'] == vnode['source'] == claim['image'] and source == claim['source'] and profile == claim['profile']
                and profile['format'] == 'luks1' and profile['kdf_hash'] == 'sha256'
                and cipher in ('aes', 'serpent', 'twofish') and profile['cipher'] == f'{cipher}-xts-plain64'
                and mount['mountpoint'] == claim['mountpoint'] and mount['source'] == dragonfly_luks1_mount_source(crypt['path'], inner)
                and mount['filesystem'] == native_type and mount['readonly'] is False and filesystem['filesystem'] == inner
                and matches_volume
                and (vnode['device'], vnode['inode']) == (source['device'], source['inode'])
                and mappings['linear']['devices'] == sorted([vnode['rdev'], metadata['rdev']])
                and mappings['crypt']['devices'] == [linear['rdev']]
                and mappings['linear']['metadata_sectors'] * 512 == profile['payload_offset']
                and mappings['crypt']['payload_sectors'] * 512 == profile['payload_bytes'] == filesystem['bytes'])
    except (KeyError, TypeError, ValueError):
        return False
