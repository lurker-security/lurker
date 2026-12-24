"""Read the native filesystem identity of one mounted BSD VeraCrypt file."""

import inspect
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

from .bsd_veracrypt_evidence import VERACRYPT_AUXILIARY
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.dragonfly.dragonfly_luks1_chain import dragonfly_encrypted_fuse_identity, dragonfly_mapper_node
from lurker_lab.suites.dragonfly.dragonfly_mount import (DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_VERACRYPT_PROVIDER, administrator_dragonfly_mount_source,
                              dragonfly_veracrypt_mapper, observe_dragonfly_veracrypt_mount)
from lurker_lab.suites.dragonfly.dragonfly_partition import dragonfly_disk_output
from lurker_lab.suites.dragonfly.dragonfly_plain_fuse import dragonfly_fuse_volume_identity, verify_dragonfly_plain_fuse_label
from lurker_lab.suites.dragonfly.dragonfly_ufs1_identity import dragonfly_ufs1_identity
from lurker_lab.suites.freebsd.freebsd_ufs2_identity import freebsd_ufs2_identity
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.openbsd.openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity, node_identity,
                                     raw_ffs1_identity, raw_ffs2_identity, raw_node, vnode_backing_identity)
from lurker_lab.suites.openbsd.openbsd_exchange_filesystem import (OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_extent, openbsd_exchange_filesystem,
                                         openbsd_exchange_writer)
from lurker_lab.common.openbsd_guard import administrator_python, root_path
from lurker_lab.suites.openbsd.openbsd_mount import administrator_mount_source, is_openbsd_reboot_mountpoint, observe_openbsd_mount
from lurker_lab.suites.packages.pkg_guard import guard_owner
from lurker_lab.suites.storage.storage_source_digest import VERACRYPT_HEADER_REGION


def observe_openbsd_veracrypt(request, *, filesystem='ufs2', allow_confirmed_reboot=False):
    if (filesystem not in ('ufs1', 'ufs2') or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'source'}
            or not isinstance(request['source'], str)
            or re.fullmatch(r'/dev/vnd(?:0|[1-9][0-9]{0,4})a', request['source']) is None):
        raise ValueError('The FFS observation requires its assigned native provider')
    mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
    if allow_confirmed_reboot and (filesystem != 'ufs2' or not isinstance(request['lock'], dict)
            or not is_openbsd_reboot_mountpoint(request['path'], request['lock'].get('uid'))):
        raise ValueError('Reboot observation requires the original VeraCrypt FFSv2 fixture')
    options = {'allow_confirmed_reboot': True} if allow_confirmed_reboot else {}
    mount = observe_openbsd_mount(mount_request, **options)
    node = os.lstat(request['source'])
    if (mount['source'] != request['source'] or mount['filesystem'] != 'ffs' or mount['readonly'] is not False
            or not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or mount['root']['device'] != node.st_rdev):
        raise ValueError('The original OpenBSD mount differs from its writable FFS provider')
    unit = request['source'].removeprefix('/dev/').removesuffix('a')
    read_superblock = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
    superblock = read_superblock(unit, node.st_rdev, provider='vnd')
    if observe_openbsd_mount(mount_request, **options) != mount:
        raise ValueError('The original OpenBSD mount changed during its FFS observation')
    return superblock


def administrator_openbsd_veracrypt_source(filesystem='ufs2', *, allow_confirmed_reboot=False):
    if filesystem not in ('ufs1', 'ufs2'):
        raise ValueError('OpenBSD VeraCrypt requires its assigned native filesystem')
    source = administrator_mount_source(allow_confirmed_reboot=allow_confirmed_reboot).rsplit('\ntry:\n', 1)[0]
    source += f'\nfrom contextlib import contextmanager\nimport os,platform,re,stat,struct\nFFS2_OFFSET={FFS2_OFFSET}\n'
    source += f'FFS1_OFFSET={FFS1_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\nOPENBSD_FILESYSTEM={filesystem!r}\n'
    functions = (node_identity, raw_node, ffs1_identity, ffs2_identity, raw_ffs1_identity, raw_ffs2_identity,
                 observe_openbsd_veracrypt)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('FFS observation request exceeds its bound')
 print(json.dumps(observe_openbsd_veracrypt(load_json(raw),filesystem=OPENBSD_FILESYSTEM,
                  allow_confirmed_reboot=ALLOW_CONFIRMED_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except (OSError, ValueError, KeyError, TypeError):
 raise SystemExit(1)
'''
    return source


def observe_openbsd_veracrypt_provider(request, filesystem):
    exchange = filesystem in OPENBSD_EXCHANGE_TOOLS
    if (filesystem not in {'ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS} or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'provider', 'auxiliary', 'source_bytes', 'gid'}
            or not isinstance(request['provider'], str)
            or re.fullmatch(r'/dev/vnd(?:0|[1-9][0-9]{0,4})a', request['provider']) is None
            or not isinstance(request['auxiliary'], str) or re.fullmatch(VERACRYPT_AUXILIARY, request['auxiliary']) is None
            or type(request['source_bytes']) is not int or not 128 * 1024**2 <= request['source_bytes'] < 2**63
            or request['source_bytes'] % 512 or type(request['gid']) is not int or request['gid'] < 0):
        raise ValueError('OpenBSD VeraCrypt requires its original mount and auxiliary provider')

    def native(argv):
        root_path(argv[0])
        result = subprocess.run(argv, capture_output=True, timeout=10, env={'LC_ALL': 'C'})
        if result.returncode or result.stderr or len(result.stdout) > 1024**2:
            raise ValueError('OpenBSD VeraCrypt provider observation did not complete')
        return result.stdout.decode('utf-8', 'strict')

    path = request['path']
    lock = request['lock']
    mount_request = {'schema': request['schema'], 'lock': lock, 'path': path}
    aux_request = mount_request | {'path': request['auxiliary']}
    mount = observe_openbsd_mount(mount_request)
    aux_mount = observe_openbsd_mount(aux_request)
    provider = request['provider']
    if (mount['source'] != ('fusefs' if exchange else provider) or mount['filesystem'] != ('fuse' if exchange else 'ffs')
            or mount['readonly'] is not False
            or mount['root']['uid'] != lock['uid'] or aux_mount['filesystem'] != 'fuse'
            or aux_mount['fsid'] == mount['fsid']):
        raise ValueError('OpenBSD VeraCrypt did not publish the assigned writable mount')
    unit = Path(provider).name.removesuffix('a')
    length = request['source_bytes'] - 2 * VERACRYPT_HEADER_REGION
    parent = open_mount_directory(request['auxiliary'])
    try:
        def backing():
            image = os.stat('volume', dir_fd=parent, follow_symlinks=False)
            vnode = vnode_backing_identity(unit)
            if (mount_root_metadata(os.fstat(parent)) != aux_mount['root'] or not stat.S_ISREG(image.st_mode)
                    or image.st_size != length
                    or (vnode['source_device'], vnode['source_inode']) != (image.st_dev, image.st_ino)):
                raise ValueError('OpenBSD VeraCrypt vnode does not cover the original auxiliary volume')
            return vnode

        vnode = backing()
        if exchange:
            facts = openbsd_exchange_filesystem(filesystem, provider, path, lock['uid'], request['gid'], length, native)
        else:
            node = os.lstat(provider)
            if (not stat.S_ISBLK(node.st_mode) or node.st_uid != 0 or node.st_mode & 0o022
                    or mount['root']['device'] != node.st_rdev):
                raise ValueError('OpenBSD VeraCrypt FFS mount differs from its assigned block device')
            read = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
            identity = read(unit, node.st_rdev, provider='vnd')
            if not 0 < identity['filesystem_bytes'] <= length or node_identity(os.lstat(provider)) != node_identity(node):
                raise ValueError('OpenBSD VeraCrypt FFS extent or device changed during observation')
            facts = {'filesystem': identity, 'block_identity': list(node_identity(node))}
        if (backing() != vnode or observe_openbsd_mount(mount_request) != mount
                or observe_openbsd_mount(aux_request) != aux_mount):
            raise ValueError('OpenBSD VeraCrypt mount or auxiliary provider changed during observation')
    finally:
        os.close(parent)
    return facts | {'vnode': vnode, 'mount_id': 'fsid:' + mount['fsid'], 'auxiliary_fsid': aux_mount['fsid']}


def administrator_openbsd_veracrypt_provider_source(filesystem):
    if filesystem not in {'ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS}:
        raise ValueError('OpenBSD VeraCrypt requires its assigned native filesystem')
    source = administrator_mount_source().rsplit('\ntry:\n', 1)[0]
    source += ('\nfrom contextlib import contextmanager\nfrom pathlib import Path\n'
               'import fcntl,os,platform,re,stat,struct,subprocess\n'
               'VND_QUERY=struct.Struct("@1024siIQ")\n'
               'VNDIOCGET=0xc0000000 | (VND_QUERY.size << 16) | (ord("F") << 8) | 3\n')
    source += f'VERACRYPT_HEADER_REGION={VERACRYPT_HEADER_REGION}\nVERACRYPT_AUXILIARY={VERACRYPT_AUXILIARY!r}\n'
    source += f'OPENBSD_EXCHANGE_TOOLS={OPENBSD_EXCHANGE_TOOLS!r}\n'
    source += f'FFS1_OFFSET={FFS1_OFFSET}\nFFS2_OFFSET={FFS2_OFFSET}\nSUPERBLOCK_SIZE={SUPERBLOCK_SIZE}\n'
    functions = (node_identity, raw_node, vnode_backing_identity, ffs1_identity, ffs2_identity,
                 raw_ffs1_identity, raw_ffs2_identity, decode_exfat_boot_sector, decode_ntfs_boot_sector,
                 openbsd_exchange_extent, openbsd_exchange_writer, openbsd_exchange_filesystem,
                 observe_openbsd_veracrypt_provider)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('VeraCrypt provider request exceeds its bound')
 print(json.dumps(observe_openbsd_veracrypt_provider(load_json(raw),{filesystem!r}),sort_keys=True,allow_nan=False))
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
 raise SystemExit(1)
'''


def observe_dragonfly_veracrypt_fuse(request, filesystem):
    if (filesystem not in DRAGONFLY_ENCRYPTED_FUSE or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'path', 'source', 'source_bytes', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or request['action'] not in {'mounted', 'released'}
            or not isinstance(request['path'], str) or re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-v01-[a-z0-9_]{8}/mnt', request['path']) is None
            or not isinstance(request['source'], str) or type(request['source_bytes']) is not int
            or not 64 * 1024**2 <= request['source_bytes'] < 2**63 or request['source_bytes'] % 512):
        raise ValueError('DragonFly VeraCrypt FUSE requires the original mount and source extent')
    owner = guard_owner(request['lock'])
    if owner['host_id'] != 'dragonflybsd':
        raise ValueError('DragonFly VeraCrypt FUSE requires the original host lock')
    mapper = dragonfly_veracrypt_mapper(request['source'], filesystem)
    if request['action'] == 'released':
        result = {'released': not os.path.lexists(mapper) and not os.path.lexists(request['source'])}
    else:
        mount_request = {key: request[key] for key in ('schema', 'lock', 'path')}
        mount = observe_dragonfly_veracrypt_mount(mount_request, case_id='V01', filesystem=filesystem)
        if mount['source'] != request['source']:
            raise ValueError('DragonFly VeraCrypt FUSE mount names a different mapper')
        payload_bytes = request['source_bytes'] - 2 * VERACRYPT_HEADER_REGION
        node = dragonfly_mapper_node(mapper)
        status = dragonfly_disk_output('/sbin/dmsetup', 'status', Path(mapper).name).split()
        if status != ['0', str(payload_bytes // 512), 'crypt']:
            raise ValueError('DragonFly VeraCrypt FUSE mapper extent differs from the original source')
        result = dragonfly_encrypted_fuse_identity(mapper, filesystem, payload_bytes)
        if (dragonfly_mapper_node(mapper) != node
                or observe_dragonfly_veracrypt_mount(mount_request, case_id='V01', filesystem=filesystem) != mount):
            raise ValueError('DragonFly VeraCrypt FUSE mount or mapper changed during observation')
    guard_owner(owner)
    return result


def administrator_dragonfly_veracrypt_fuse_source(filesystem):
    if filesystem not in DRAGONFLY_ENCRYPTED_FUSE:
        raise ValueError('DragonFly VeraCrypt requires the assigned FUSE filesystem')
    source = administrator_dragonfly_mount_source(veracrypt=True, case_id='V01', filesystem=filesystem).rsplit('\ntry:\n', 1)[0]
    source += '\nimport os,re,stat,subprocess\nfrom pathlib import Path\n'
    source += f'VERACRYPT_HEADER_REGION={VERACRYPT_HEADER_REGION!r}\n'
    functions = (dragonfly_veracrypt_mapper, dragonfly_mapper_node, dragonfly_disk_output, verify_dragonfly_plain_fuse_label,
                 decode_exfat_boot_sector, decode_ext4_superblock, decode_ntfs_boot_sector, dragonfly_fuse_volume_identity,
                 dragonfly_encrypted_fuse_identity, observe_dragonfly_veracrypt_fuse)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly VeraCrypt FUSE request exceeds its bound')
 print(json.dumps(observe_dragonfly_veracrypt_fuse(load_json(raw),{filesystem!r}),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({{'state':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
'''


def native_veracrypt_filesystem(lifecycle, label, volume, *, filesystem=None):
    from lurker_lab.common.records import json_bytes
    system = lifecycle.identity.system
    if filesystem is not None and (filesystem != 'ufs1' or system not in ('FreeBSD', 'OpenBSD', 'DragonFly')):
        raise ValueError('VeraCrypt filesystem observation requires its assigned native route')
    if system == 'FreeBSD':
        result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/dumpfs', '-s', volume['source']])
        record = freebsd_ufs2_identity(result.decode('utf-8', 'strict'), 536608768, veracrypt=True,
                                      filesystem=filesystem or 'ufs2')
        return {'filesystem': record['filesystem'], 'id': record['filesystem_id']}
    if system == 'OpenBSD':
        version = filesystem or 'ufs2'
        request = {'schema': 1, 'lock': lifecycle.owner, 'path': volume['mountpoint'], 'source': volume['source']}
        reboot_options = {'allow_confirmed_reboot': True} if lifecycle.confirmed_handoff else {}
        argv = [*lifecycle.sudo, administrator_python(), '-I', '-S', '-B', '-c',
                administrator_openbsd_veracrypt_source(version, **reboot_options)]
        facts = load_json(lifecycle.native(label, argv, control_input=json_bytes(request)))
        if (facts.get('filesystem') != version or facts.get('superblock_offset') != (FFS1_OFFSET if version == 'ufs1' else FFS2_OFFSET)
                or re.fullmatch(r'[a-f0-9]{8}:[a-f0-9]{8}', facts.get('id', '')) is None):
            raise ValueError('Native FFS observation omitted the original filesystem identity')
        return {'filesystem': version, 'id': facts['id']}
    if system == 'DragonFly':
        if filesystem == 'ufs1':
            provider = volume['source']
            if volume['filesystem'] != 'ufs' or re.fullmatch(DRAGONFLY_VERACRYPT_PROVIDER, provider) is None:
                raise ValueError('DragonFly UFS1 requires its original VeraCrypt mapper')
            source_bytes = lifecycle.original.get('length_bytes', lifecycle.image_bytes)
            payload_bytes = source_bytes - 2 * VERACRYPT_HEADER_REGION
            status = lifecycle.native(label + '-mapper', [*lifecycle.sudo, '/sbin/dmsetup', 'status', Path(provider).name])
            if payload_bytes % 512 or status.split() != [b'0', str(payload_bytes // 512).encode('ascii'), b'crypt']:
                raise ValueError('DragonFly UFS1 mapper extent differs from the original VeraCrypt source')
            result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/dumpfs', provider])
            return dragonfly_ufs1_identity(result.decode('utf-8', 'strict'), payload_bytes)
        result = lifecycle.native(label, [*lifecycle.sudo, '/sbin/hammer2', '-s', volume['mountpoint'], 'pfs-fsid', 'DATA'])
        identifier = result.decode('ascii', 'strict').strip()
        parsed = uuid.UUID(identifier)
        if str(parsed) != identifier or parsed.int == 0:
            raise ValueError('Native HAMMER2 DATA filesystem lacks a persistent identity')
        return {'filesystem': 'hammer2', 'id': identifier}
    raise ValueError('Filesystem observation requires the assigned BSD')
