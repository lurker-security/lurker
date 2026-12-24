"""Bind a NetBSD CGD recovery record to the suite's assigned GPT partition."""

import inspect
import json
import os
from pathlib import Path
import pwd
import re
import stat

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.bsd.bsd_storage_access import ACTIONS, bsd_access_record
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.fat32_identity import decode_fat32_boot_sector
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from .netbsd_cgd_chain import (CGD_DISKLABEL_MOUNTS, CGD_EXTENT_CHECK_FILESYSTEMS, CGD_HAMMER2_MIN_BYTES,
                               CGD_REFUSE_FILESYSTEMS, cgd_ext4_identity, cgd_hammer2_identity, cgd_mount_names,
                               cgd_partition_identity, cgd_slice_extent)
from .netbsd_cgd_parameters import CGD_PARAMETERS, cgd_parameters
from .netbsd_ffs_identity import ffs_superblock_identity
from .netbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .netbsd_partition import (DISK, MAX_BYTES, WEDGE, assigned_partition, ata_identity, gpt_data_partition,
                               native_output, node_identity, wedge_extent, wedge_geometry)
from .netbsd_zfs_backing import (netbsd_cgd_zfs_device, netbsd_zfs_identity, netbsd_zfs_pool_names,
                                 require_netbsd_zfs_export, validate_netbsd_cgd_pool_name)
from lurker_lab.suites.storage.payload_files import PAYLOAD_DIRECTORY
from lurker_lab.suites.storage.payload_fixture import drop_control_user


BASE = '/srv/build/lurker/protected/lab/netbsd-wedge-fixtures'


def wedge_parameters(path, *, verification='ffs'):
    if not os.path.lexists(path):
        return None
    target = root_path(path, single=True)

    def signature(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if stat.S_IMODE(before.st_mode) != 0o600 or not 0 < before.st_size <= 4096:
            raise ValueError('CGD parameters are outside their private mode or size')
        data = stream.read(4097)
        if (len(data) != before.st_size or signature(os.fstat(stream.fileno())) != signature(before)
                or signature(target.lstat()) != signature(before)):
            raise ValueError('CGD parameters changed during inspection')
    facts = {'device': before.st_dev, 'inode': before.st_ino, 'profile': cgd_parameters(data, verification=verification)}
    return facts, data


def wedge_fixture(request, *, filesystem='ufs2'):
    required = {'schema', 'action', 'lock', 'transaction', 'assignment', 'partition', 'parameters'}
    if filesystem == 'zfs':
        required.add('pool')
    if (filesystem not in {'ufs1', 'ufs2', *CGD_DISKLABEL_MOUNTS} or set(request) != required or request['schema'] != 1
            or request['action'] not in {'admit', 'prepare', 'closed', 'open', 'access', 'retire'}
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('the CGD fixture requires its exact native request')
    owner = guard_owner(request['lock'])
    action, assignment = request['action'], request['assignment']
    prefix = Path(BASE) / request['transaction']
    target = prefix / 'mount'
    mounted = action in {'open', 'access'}
    disklabel = filesystem in CGD_DISKLABEL_MOUNTS
    verification = 'disklabel' if disklabel else 'ffs'
    partition = assigned_partition(assignment, mounted_on=str(target) if mounted else None, filesystem=filesystem)
    mapping = partition.pop('mapping', None)
    pool = request.get('pool')
    if pool is not None and not mounted:
        require_netbsd_zfs_export(pool, lambda argv: native_output(*argv))
    if (action == 'admit' and request['partition'] is not None
            or action != 'admit' and request['partition'] != partition):
        raise ValueError('the assigned CGD partition changed')
    path = Path('/var/db/lurker/cgd') / (partition['partition_uuid'] + '.cgdparams')
    params = wedge_parameters(path, verification=verification)
    binding = {'schema': 1, 'lock': owner, 'transaction': request['transaction'], 'assignment': assignment,
               'partition': partition, 'filesystem': filesystem}
    if action in {'admit', 'prepare'}:
        if params is not None:
            raise ValueError('the assigned GPT UUID already has CGD recovery parameters')
        if action == 'admit':
            return {'partition': partition, 'parameters': None, 'mapping': None, 'mountpoint': str(target)}
        guard_owner(owner)
        root_directory(prefix.parent, 0o755)
        # The login user's descriptor walk needs to open each parent for reading.
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
        account = pwd.getpwuid(owner['uid'])
        target.mkdir(mode=0o700)
        os.chown(target, owner['uid'], account.pw_gid)
        target.chmod(0o700)
        identity = target.lstat()
        marker = prefix / 'identity'
        with marker.open('x') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({'binding': binding, 'underlay': mount_root_metadata(identity)}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
    else:
        root_path(prefix, True)
        marker = root_path(prefix / 'identity', single=True)
        claim = load_json(marker.read_bytes())
        if claim['binding'] != binding:
            raise ValueError('the CGD wedge differs from its original owner or partition')
        identity = target.lstat()
        if (not stat.S_ISDIR(identity.st_mode) or identity.st_uid != owner['uid']
                or identity.st_gid != pwd.getpwuid(owner['uid']).pw_gid or stat.S_IMODE(identity.st_mode) != 0o700):
            raise ValueError('the CGD fixture lost its private mount directory')
        if mapping is None and (claim['underlay'] != mount_root_metadata(identity) or os.listdir(target)):
            raise ValueError('the closed CGD fixture mount directory changed')
    parameters = params[0] if params is not None else None
    if request['parameters'] is not None and request['parameters'] != parameters:
        raise ValueError('the original CGD recovery record changed after creation')
    if mounted:
        if parameters is None or request['parameters'] is None:
            raise ValueError('the active CGD mount requires its original recovery record')
        unit = mapping['unit']
        raw = '/dev/r' + unit + ('a' if disklabel else 'd')
        device = node_identity(mapping['path'], block=True)
        raw_device = node_identity(raw)
        if ((filesystem not in {'hammer2', *CGD_EXTENT_CHECK_FILESYSTEMS} and identity.st_dev != device['rdev'])
                or os.minor(device['rdev']) != os.minor(raw_device['rdev'])):
            raise ValueError('the mounted device differs from its native CGD nodes')
        if disklabel:
            raw_info = Path(raw).lstat()
            if (raw_info.st_dev, raw_info.st_ino, raw_info.st_rdev) != tuple(raw_device[name] for name in ('device', 'inode', 'rdev')):
                raise ValueError('the mounted disklabel slice changed before observation')
            current_pool = mapping['mount']['source'] if filesystem == 'zfs' else None
            if pool is not None and pool != current_pool:
                raise ValueError('the original CGD ZFS pool name changed')
            mapping[filesystem] = cgd_partition_identity(raw, raw_info, partition['length_bytes'], filesystem,
                                                         mountpoint=str(target), output=lambda argv: native_output(*argv),
                                                         pool=current_pool)
            if mount_root_metadata(target.lstat()) != mount_root_metadata(identity):
                raise ValueError('the mounted CGD root changed during observation')
        else:
            mapping['ffs'] = ffs_superblock_identity(native_output('/usr/sbin/dumpfs', '-s', raw), raw, filesystem=filesystem)
    if action == 'retire':
        if parameters is not None:
            if request['parameters'] != parameters:
                raise ValueError('retirement requires the original CGD recovery record')
            saved = prefix / 'original.cgdparams'
            with saved.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(params[1])
                stream.flush()
                os.fsync(stream.fileno())
            directory = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            if (assigned_partition(assignment, filesystem=filesystem) != partition
                    or wedge_parameters(path, verification=verification) != params):
                raise ValueError('the CGD partition or recovery record changed before retirement')
            guard_owner(owner)
            path.unlink()
        guard_owner(owner)
        if mount_root_metadata(target.lstat()) != mount_root_metadata(identity):
            raise ValueError('the CGD mount directory changed before retirement')
        target.rmdir()
    guard_owner(owner)
    result = {'partition': partition, 'parameters': parameters, 'mapping': mapping, 'mountpoint': str(target)}
    if action == 'access':
        if filesystem in CGD_EXTENT_CHECK_FILESYSTEMS and mapping[filesystem]['within_slice'] is not True:
            raise ValueError('CGD payload access requires the original disklabel slice bounds')
        observer = pwd.getpwnam('nobody')
        if observer.pw_uid in {0, owner['uid']} or observer.pw_gid in {0, identity.st_gid}:
            raise ValueError('CGD access requires a distinct unprivileged account')
        descriptor = open_mount_directory(str(prefix))
        try:
            parent = mount_root_metadata(os.fstat(descriptor))
            if (parent != mount_root_metadata(prefix.lstat()) or parent['mode'] != 0o40755
                    or not os.path.samestat(identity, os.stat(target.name, dir_fd=descriptor, follow_symlinks=False))):
                raise ValueError('CGD access lost its original parent or mount')
            drop_control_user(observer)
            result['access'] = bsd_access_record(descriptor, 'mount', parent)
        finally:
            os.close(descriptor)
    return result


def administrator_wedge_source(filesystem='ufs2'):
    if filesystem not in {'ufs1', 'ufs2', *CGD_DISKLABEL_MOUNTS}:
        raise ValueError('The NetBSD wedge requires its assigned filesystem')
    source = ('import base64,grp,hashlib,json,os,platform,pwd,re,stat,struct,subprocess,sys\nfrom pathlib import Path\n'
              'from uuid import UUID\n'
              f'DISK={DISK!r}\nWEDGE={WEDGE!r}\nMAX_BYTES={MAX_BYTES!r}\nBASE={BASE!r}\n'
              f'ACTIONS={ACTIONS!r}\nPAYLOAD_DIRECTORY={PAYLOAD_DIRECTORY!r}\n'
              f'CGD_DISKLABEL_MOUNTS={CGD_DISKLABEL_MOUNTS!r}\n'
              f'CGD_HAMMER2_MIN_BYTES={CGD_HAMMER2_MIN_BYTES}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
              f'CGD_REFUSE_FILESYSTEMS={CGD_REFUSE_FILESYSTEMS!r}\n'
              f'CGD_EXTENT_CHECK_FILESYSTEMS={CGD_EXTENT_CHECK_FILESYSTEMS!r}\n'
              f'CGD_PARAMETERS=re.compile({CGD_PARAMETERS.pattern!r})\n')
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_identity, guard_owner,
                 parse_native_mounts, wedge_extent, wedge_geometry, ata_identity, gpt_data_partition,
                 native_output, node_identity, validate_netbsd_cgd_pool_name, netbsd_cgd_zfs_device,
                 netbsd_zfs_pool_names, require_netbsd_zfs_export, cgd_mount_names, assigned_partition,
                 cgd_parameters, ffs_superblock_identity, decode_zfs_pool, netbsd_zfs_identity,
                 decode_fat32_boot_sector, decode_ntfs_boot_sector, decode_ext4_superblock, decode_exfat_boot_sector,
                 cgd_slice_extent, cgd_hammer2_identity, cgd_ext4_identity, cgd_partition_identity,
                 mount_root_metadata, open_mount_directory, drop_control_user, bsd_access_record,
                 wedge_parameters, wedge_fixture)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise ValueError('the CGD fixture request exceeds its byte limit')
    print(json.dumps(wedge_fixture(load_json(raw), filesystem={filesystem!r}), sort_keys=True, allow_nan=False), flush=True)
except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
    print(json.dumps({{'refused': str(error)}}), flush=True)
    raise SystemExit(1)
'''
