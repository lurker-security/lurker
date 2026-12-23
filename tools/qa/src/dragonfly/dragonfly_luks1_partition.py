"""Read the original DragonFly LUKS1 partition and its live mapping chain."""

import hashlib
import inspect
import os
from pathlib import Path
import re
import stat
from uuid import UUID

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from .dragonfly_luks1_chain import (dragonfly_encrypted_fuse_identity, dragonfly_hammer2_luks1_identity, dragonfly_live_mount,
                                   dragonfly_luks1_mount_source, dragonfly_mapper_node, dragonfly_owned_sessions,
                                   dragonfly_storage_read)
from .dragonfly_mapper_identity import dragonfly_luks1_mappers
from .dragonfly_mount import (DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_FUSE_LABEL_PREFIX, DRAGONFLY_LUKS1_MOUNTS,
                              read_dragonfly_mount)
from .dragonfly_partition import dragonfly_assigned_partition, dragonfly_device_node, dragonfly_disk_output
from .dragonfly_partition_guard import administrator_dragonfly_partition_source, dragonfly_partition_use
from .dragonfly_plain_fuse import dragonfly_fuse_volume_identity, verify_dragonfly_plain_fuse_label
from .dragonfly_ufs1_identity import dragonfly_ufs1_identity
from .dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity, read_dragonfly_vnode
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_luks1_profile import decode_luks1_profile
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.packages.pkg_guard import guard_owner, root_path


def dragonfly_luks1_partition_profile(partition):
    path, node = partition['source'], partition['node']

    def matches(descriptor):
        info = os.fstat(descriptor)
        return (stat.S_ISCHR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and {'device': info.st_dev, 'inode': info.st_ino, 'rdev': info.st_rdev} == node
                and dragonfly_device_node(path) == node)

    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not matches(descriptor):
            raise ValueError('DragonFly LUKS1 requires the original raw partition node')
        # Raw devices require sector-aligned reads. Only the public profile and digest leave the authority.
        header = os.pread(descriptor, 1024, 0)
        profile = decode_luks1_profile(header[:592], partition['length_bytes'], 'aes', system='DragonFly', source_kind='partition')
        prefix = os.pread(descriptor, profile['payload_offset'], 0)
        if (len(header) != 1024 or len(prefix) != profile['payload_offset'] or prefix[:1024] != header
                or os.pread(descriptor, len(prefix), 0) != prefix or not matches(descriptor)):
            raise ValueError('DragonFly LUKS1 partition metadata changed while it was read')
        return {'profile': profile, 'metadata_sha256': hashlib.sha256(prefix).hexdigest()}
    finally:
        os.close(descriptor)


def dragonfly_luks1_partition_mount(partition, target, owner, metadata, filesystem):
    source, node = partition['source'], partition['node']
    claim = {'image': source, 'mountpoint': target, 'lock': owner, 'filesystem': filesystem}
    [(name, session)] = dragonfly_owned_sessions(claim)
    if re.fullmatch(r'[0-9]{1,24}-[0-9]{1,24}-[0-9]{1,24}', name) is None or session.get('id') != name:
        raise ValueError('LUKS1 partition has an invalid native session identifier')
    uuid = UUID(partition['partition_uuid'])
    extent = f":{partition['offset_bytes']}:{partition['length_bytes']}"
    native_identity = {'dragonfly-gpt:' + ordered.hex() + extent for ordered in (uuid.bytes, uuid.bytes_le)}
    proof = session.get('physical') or {}
    if (session.get('version') != 1 or session.get('backend') != 'luks1' or session.get('source') != source
            or session.get('backing') != source or session.get('readonly') is not False
            or session.get('identity') != {'dev': node['device'], 'ino': node['inode']}
            or proof.get('rdev') != node['rdev'] or proof.get('bytes') != partition['length_bytes']
            or proof.get('metadata_id') not in native_identity):
        raise ValueError('DragonFly LUKS1 session differs from the assigned partition')

    suffix = name.replace('-', '_')
    crypt = '/dev/mapper/lurker_luks1_' + suffix
    linear = '/dev/mapper/lurker_linear_' + suffix
    mount = read_dragonfly_mount(target)
    native_type, _ = DRAGONFLY_LUKS1_MOUNTS[filesystem]
    mount_source = dragonfly_luks1_mount_source(crypt, filesystem)
    if (session.get('mapped') != crypt or mount['source'] != mount_source or mount['filesystem'] != native_type
            or mount['readonly'] or mount['root']['uid'] != owner['uid']
            or session.get('mounted') != {'source': mount_source, 'target': target, 'filesystem': native_type,
                                         'readonly': False, 'fsid': list(bytes.fromhex(mount['fsid']))}):
        raise ValueError('DragonFly LUKS1 mount differs from the original writable native session')

    def query(argv):
        return {'exit': 0, 'stderr': '', 'stdout': dragonfly_disk_output(*argv)}

    expected = mount | {'fsid_authority': 'administrator'}
    live = dragonfly_live_mount(claim, expected, query)
    profile = metadata['profile']
    layer = session['dragonfly_layer']
    path = str(root_path('/var/run/lurker-run/0/bsd/' + name + '.luks1-metadata', single=True))
    header = dragonfly_vnode_identity(layer['backing'], path)
    if ((header['device'], header['inode']) != (layer['identity']['dev'], layer['identity']['ino'])
            or layer['metadata_sectors'] * 512 != profile['payload_offset']
            or layer['total_sectors'] * 512 != partition['length_bytes']):
        raise ValueError('DragonFly LUKS1 has a different metadata vnode or extent')
    if hashlib.sha256(bounded_regular_file(path, 16 * 1024**2)).hexdigest() != metadata['metadata_sha256']:
        raise ValueError('DragonFly LUKS1 mapping uses a different native metadata copy')
    dragonfly_partition_use(partition, mapper=Path(linear).name, metadata_device=header['rdev'])
    linear_node, crypt_node = map(dragonfly_mapper_node, (linear, crypt))

    def mapper(path):
        return {action: dragonfly_disk_output('/sbin/dmsetup', action, Path(path).name)
                for action in ('deps', 'status')}

    mappings = dragonfly_luks1_mappers(mapper(linear), mapper(crypt), original_device=node['rdev'],
                                     metadata_vnode=header['rdev'], linear_device=linear_node['rdev'],
                                     payload_offset=profile['payload_offset'], payload_bytes=profile['payload_bytes'],
                                     source_bytes=partition['length_bytes'])
    if filesystem == 'hammer2':
        volume = dragonfly_hammer2_luks1_identity(target, profile['payload_bytes'], query)
    elif filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        volume = dragonfly_encrypted_fuse_identity(crypt, filesystem, profile['payload_bytes'])
    else:
        volume = dragonfly_ufs1_identity(dragonfly_disk_output('/sbin/dumpfs', crypt), profile['payload_bytes'])
        if volume['mount_id'] != 'fsid:' + mount['fsid']:
            raise ValueError('DragonFly LUKS1 partition mounted a different UFS1 filesystem')
    if (dragonfly_live_mount(claim, expected, query) != live or dragonfly_owned_sessions(claim) != [(name, session)]
            or dragonfly_mapper_node(linear) != linear_node or dragonfly_mapper_node(crypt) != crypt_node
            or dragonfly_luks1_partition_profile(partition) != metadata):
        raise ValueError('DragonFly LUKS1 partition mapping changed during observation')
    return {'mount': mount, 'filesystem': volume, 'mappings': mappings, 'linear': linear_node, 'crypt': crypt_node}


def observe_dragonfly_luks1_partition(request, filesystem):
    fields = {'schema', 'lock', 'assignment', 'partition', 'action', 'target'}
    if filesystem in DRAGONFLY_ENCRYPTED_FUSE:
        fields.add('closed_crypt')
    if (filesystem not in DRAGONFLY_LUKS1_MOUNTS or not isinstance(request, dict)
            or set(request) != fields
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in {'admit', 'idle', 'header', 'mounted'}
            or (request['partition'] is None) != (request['action'] == 'admit')
            or (request['target'] is not None) != (request['action'] == 'mounted')
            or request['target'] is not None and re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-v01-[a-z0-9_]{8}/mnt', request['target']) is None):
        raise ValueError('DragonFly LUKS1 partition requires the assigned request and private mountpoint')
    closed_crypt = request.get('closed_crypt')
    if closed_crypt is not None and (request['action'] not in {'idle', 'header'} or not isinstance(closed_crypt, str)
            or re.fullmatch(r'/dev/mapper/lurker_luks1_[0-9]{1,24}_[0-9]{1,24}_[0-9]{1,24}', closed_crypt) is None):
        raise ValueError('DragonFly LUKS1 close check requires the original mapper name')
    owner = guard_owner(request['lock'])
    if owner['host_id'] != 'dragonflybsd':
        raise ValueError('DragonFly LUKS1 partition requires the original DragonFly lock')
    partition = dragonfly_assigned_partition(request['assignment'])
    if request['partition'] is not None and request['partition'] != partition:
        raise ValueError('DragonFly LUKS1 partition differs from the original assignment')
    action = request['action']
    metadata = mounted = None
    if action == 'mounted':
        metadata = dragonfly_luks1_partition_profile(partition)
        mounted = dragonfly_luks1_partition_mount(partition, request['target'], owner, metadata, filesystem)
    else:
        dragonfly_partition_use(partition)
        if action == 'header':
            metadata = dragonfly_luks1_partition_profile(partition)
            dragonfly_partition_use(partition)
        if closed_crypt is not None and (os.path.lexists(closed_crypt)
                or os.path.lexists(dragonfly_luks1_mount_source(closed_crypt, filesystem))):
            raise ValueError('DragonFly LUKS1 partition still has its encrypted mapper or FUSE mount label')
    if dragonfly_assigned_partition(request['assignment']) != partition:
        raise ValueError('DragonFly LUKS1 partition identity changed during observation')
    guard_owner(owner)
    return {'partition': partition, 'metadata': metadata, 'mounted': mounted}


def administrator_dragonfly_luks1_partition_source(filesystem):
    if filesystem not in DRAGONFLY_LUKS1_MOUNTS:
        raise ValueError('DragonFly LUKS1 partition requires its assigned filesystem')
    source = administrator_dragonfly_partition_source().rsplit('\ntry:\n', 1)[0] + '\n'
    source += f'DRAGONFLY_LUKS1_MOUNTS={DRAGONFLY_LUKS1_MOUNTS!r}\nFILESYSTEM={filesystem!r}\n'
    source += f'DRAGONFLY_ENCRYPTED_FUSE={DRAGONFLY_ENCRYPTED_FUSE!r}\nDRAGONFLY_FUSE_LABEL_PREFIX={DRAGONFLY_FUSE_LABEL_PREFIX!r}\n'
    functions = (bounded_regular_file, mount_root_metadata, open_mount_directory, read_dragonfly_mount,
                 dragonfly_owned_sessions, dragonfly_storage_read, dragonfly_mapper_node, dragonfly_live_mount,
                 dragonfly_hammer2_luks1_identity, dragonfly_ufs1_identity, dragonfly_luks1_mappers,
                 dragonfly_luks1_mount_source, dragonfly_encrypted_fuse_identity, verify_dragonfly_plain_fuse_label,
                 dragonfly_fuse_volume_identity, decode_exfat_boot_sector, decode_ext4_superblock, decode_ntfs_boot_sector,
                 read_dragonfly_vnode, decode_dragonfly_vnode, dragonfly_vnode_identity, decode_luks1_profile,
                 dragonfly_luks1_partition_profile, dragonfly_luks1_partition_mount, observe_dragonfly_luks1_partition)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly LUKS1 partition request exceeds its bound')
 print(json.dumps(observe_dragonfly_luks1_partition(load_json(raw),FILESYSTEM),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({'state':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
