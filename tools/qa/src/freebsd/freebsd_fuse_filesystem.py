"""Read a FreeBSD filesystem identity from its admitted MD provider."""

import inspect
import os
from pathlib import Path
import platform
import re
import stat
import subprocess

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .freebsd_state import parse_mounts
from .freebsd_zfs_identity import (FREEBSD_VAULT_ZFS_POOL, decode_freebsd_zfs_filesystem,
                                  read_freebsd_zfs_filesystem, validate_freebsd_vault_pool)
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_path


FREEBSD_FUSE_FILESYSTEMS = ('exfat', 'ntfs')
FREEBSD_MD_FILESYSTEM_MOUNTS = {'ext4': 'ext2fs', 'hammer2': 'hammer2', 'zfs': 'zfs',
                              **dict.fromkeys(FREEBSD_FUSE_FILESYSTEMS, 'fusefs')}
VERACRYPT_PAYLOAD_BYTES = 536608768


def freebsd_fuse_sector_matches(filesystem, logical_bytes, provider_bytes):
    # mkexfatfs can use 512-byte logical sectors on a 4096-byte GELI mapping.
    return logical_bytes == provider_bytes or (filesystem == 'exfat' and (logical_bytes, provider_bytes) == (512, 4096))


def decode_freebsd_fuse_filesystem(header, filesystem, size, sector_bytes):
    if (filesystem not in FREEBSD_FUSE_FILESYSTEMS
            or type(size) is not int or not 512 <= size < 1 << 63
            or sector_bytes not in {512, 4096} or size % sector_bytes):
        raise ValueError('FreeBSD FUSE filesystem requires its admitted provider and extent')
    decode = decode_exfat_boot_sector if filesystem == 'exfat' else decode_ntfs_boot_sector
    facts = decode(header, size)
    if not int(facts['filesystem_id'], 16) or not freebsd_fuse_sector_matches(filesystem, facts['sector_bytes'], sector_bytes):
        raise ValueError('FreeBSD FUSE filesystem has a different sector size or lacks a serial')
    return facts


def read_freebsd_fuse_filesystem(path, filesystem, size, sector_bytes):
    return decode_freebsd_fuse_filesystem(read_freebsd_md_header(path, sector_bytes)[:512], filesystem, size, sector_bytes)


def freebsd_md_mount_source(provider, filesystem):
    return provider + '@DATA' if filesystem == 'hammer2' else provider


def read_freebsd_md_header(path, read_bytes, *, stable_prefix=None):
    if re.fullmatch(r'/dev/md(?:0|[1-9][0-9]{0,7})(?:\.eli)?', path) is None or read_bytes not in {512, 4096}:
        raise ValueError('FreeBSD filesystem requires its admitted MD provider and aligned read')
    before = os.lstat(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        held = os.fstat(descriptor)
        if (not stat.S_ISCHR(held.st_mode) or held.st_uid != 0 or held.st_mode & 0o002
                or not os.path.samestat(before, held) or before.st_rdev != held.st_rdev):
            raise ValueError('FreeBSD filesystem lost its original raw provider')
        read = os.pread(descriptor, read_bytes, 0)
        after = os.lstat(path)
        repeated = os.pread(descriptor, read_bytes, 0)
        if (len(read) != read_bytes or len(repeated) != read_bytes or repeated[:stable_prefix] != read[:stable_prefix]
                or not os.path.samestat(after, held) or after.st_rdev != held.st_rdev):
            raise ValueError('FreeBSD filesystem changed during its aligned header read')
        return read
    finally:
        os.close(descriptor)


def decode_freebsd_ext4_filesystem(superblock, size, sector_bytes):
    if (type(size) is not int or not 4096 <= size < 1 << 63
            or sector_bytes not in {512, 4096} or size % sector_bytes):
        raise ValueError('FreeBSD ext4 requires its admitted provider extent')
    facts = decode_ext4_superblock(superblock, size)
    if not 0 <= size - facts['filesystem_bytes'] < facts['block_bytes']:
        raise ValueError('FreeBSD ext4 extent differs from its original provider')
    return facts


def read_freebsd_ext4_filesystem(path, size, sector_bytes):
    return decode_freebsd_ext4_filesystem(read_freebsd_md_header(path, 4096)[1024:2048], size, sector_bytes)


def decode_freebsd_hammer2_filesystem(signature, size, output):
    if signature not in {bytes.fromhex('11201705324D4148'), bytes.fromhex('48414D3205172011')}:
        raise ValueError('FreeBSD HAMMER2 provider lacks its native volume signature')
    filesystem_id, cluster_uuid = (output(command).strip() for command in ('pfs-fsid', 'pfs-clid'))
    if any(re.fullmatch(HAMMER2_UUID, value) is None or not int(value.replace('-', ''), 16)
           for value in (filesystem_id, cluster_uuid)):
        raise ValueError('FreeBSD HAMMER2 DATA lacks its filesystem or cluster UUID')
    return {'filesystem': 'hammer2', 'provider_bytes': size, 'filesystem_id': filesystem_id, 'cluster_uuid': cluster_uuid}


def read_freebsd_hammer2_filesystem(provider, target, size, output):
    # Only the format signature is stable while the mounted filesystem flushes metadata.
    first = read_freebsd_md_header(provider, 4096, stable_prefix=8)
    tool = ['/usr/local/sbin/hammer2', '-s', target]
    return decode_freebsd_hammer2_filesystem(first[:8], size, lambda command: output([*tool, command, 'DATA']))


def observe_freebsd_veracrypt_md(request, filesystem):
    if (platform.system() != 'FreeBSD' or filesystem not in FREEBSD_MD_FILESYSTEM_MOUNTS or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'mount', 'source'}
            or type(request['schema']) is not int or request['schema'] != 1):
        raise ValueError('FreeBSD VeraCrypt requires its assigned MD mount request')
    owner = guard_owner(request['lock'])
    mount, source = request['mount'], request['source']
    target = mount['mountpoint']
    mount_type = FREEBSD_MD_FILESYSTEM_MOUNTS[filesystem]
    if filesystem == 'zfs':
        validate_freebsd_vault_pool(source)
        mount_source = source
    else:
        if not isinstance(source, str) or re.fullmatch(r'/dev/md(?:0|[1-9][0-9]{0,7})', source) is None:
            raise ValueError('FreeBSD VeraCrypt requires its assigned MD provider')
        mount_source = freebsd_md_mount_source(source, filesystem)
    if (re.fullmatch(r'/srv/build/lurker/workspace/test/lurker-v01-[a-z0-9_]{8}/mnt', target) is None
            or mount['system'] != 'FreeBSD' or mount['source'] != mount_source or mount['filesystem'] != mount_type
            or mount['readonly'] is not False or mount['fsid_authority'] != 'descriptor'
            or mount['root']['uid'] != owner['uid'] or mount['root']['mode'] != 0o40700):
        raise ValueError('FreeBSD VeraCrypt requires its original private writable mount')

    def read(argv):
        tool = str(root_path(Path(argv[0]).resolve(strict=True)))
        result = subprocess.run([tool, *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 1024**2:
            raise ValueError('FreeBSD native mount or provider observation failed')
        return result.stdout

    def check_mount(descriptor):
        rows = parse_mounts(read(['/sbin/mount', '-p']))
        [row] = [value for value in rows if mount_unescape(value['target']) == target
                 or mount_unescape(value['source']) in {source, mount_source}]
        if (mount_unescape(row['target']) != target or mount_unescape(row['source']) != mount_source
                or row['type'] != mount_type or set(row['flags']) & {'rw', 'ro'} != {'rw'}
                or mount_root_metadata(os.fstat(descriptor)) != mount['root']
                or mount_root_metadata(os.lstat(target)) != mount['root']):
            raise ValueError('FreeBSD mount changed while its provider was observed')
        if filesystem == 'ext4' and os.lstat(source).st_rdev != mount['root']['device']:
            raise ValueError('FreeBSD ext4 mount belongs to a different provider')
        return row

    descriptor = open_mount_directory(target)
    try:
        row = check_mount(descriptor)
        provider = source
        if filesystem == 'zfs':
            filesystem_facts = read_freebsd_zfs_filesystem(source, VERACRYPT_PAYLOAD_BYTES, read, geli=False)
            provider = filesystem_facts['vdev']
        extent = read(['/usr/sbin/diskinfo', provider])
        if extent.split()[:4] != [provider, '512', str(VERACRYPT_PAYLOAD_BYTES), str(VERACRYPT_PAYLOAD_BYTES // 512)]:
            raise ValueError('FreeBSD VeraCrypt provider has a different native payload extent')
        if filesystem == 'ext4':
            filesystem_facts = read_freebsd_ext4_filesystem(source, VERACRYPT_PAYLOAD_BYTES, 512)
        elif filesystem == 'hammer2':
            filesystem_facts = read_freebsd_hammer2_filesystem(source, target, VERACRYPT_PAYLOAD_BYTES, read)
        elif filesystem == 'zfs':
            if read_freebsd_zfs_filesystem(source, VERACRYPT_PAYLOAD_BYTES, read, geli=False) != filesystem_facts:
                raise ValueError('FreeBSD VeraCrypt ZFS pool changed during inspection')
        else:
            filesystem_facts = read_freebsd_fuse_filesystem(source, filesystem, VERACRYPT_PAYLOAD_BYTES, 512)
        if read(['/usr/sbin/diskinfo', provider]) != extent or check_mount(descriptor) != row:
            raise ValueError('FreeBSD VeraCrypt provider or mount changed during inspection')
        guard_owner(owner)
        return filesystem_facts
    finally:
        os.close(descriptor)


def administrator_freebsd_veracrypt_md_source(filesystem):
    if filesystem not in FREEBSD_MD_FILESYSTEM_MOUNTS:
        raise ValueError('FreeBSD VeraCrypt requires an admitted MD filesystem')
    source = ('import json,os,platform,re,stat,subprocess,sys\nfrom pathlib import Path\n'
              f'FREEBSD_FUSE_FILESYSTEMS={FREEBSD_FUSE_FILESYSTEMS!r}\nVERACRYPT_PAYLOAD_BYTES={VERACRYPT_PAYLOAD_BYTES}\n'
              f'FREEBSD_VAULT_ZFS_POOL={FREEBSD_VAULT_ZFS_POOL!r}\n'
              f'FREEBSD_MD_FILESYSTEM_MOUNTS={FREEBSD_MD_FILESYSTEM_MOUNTS!r}\nHAMMER2_UUID={HAMMER2_UUID!r}\n')
    functions = (unique_object, reject_constant, load_json, boot_fields, boot_matches, guard_owner, root_path,
                 parse_mounts, mount_unescape, open_mount_directory, mount_root_metadata, decode_exfat_boot_sector,
                 decode_ntfs_boot_sector, decode_ext4_superblock, freebsd_fuse_sector_matches, decode_freebsd_fuse_filesystem,
                 freebsd_md_mount_source, read_freebsd_md_header, read_freebsd_fuse_filesystem,
                 decode_freebsd_ext4_filesystem, decode_freebsd_hammer2_filesystem, read_freebsd_ext4_filesystem, read_freebsd_hammer2_filesystem,
                 decode_zfs_pool, validate_freebsd_vault_pool, decode_freebsd_zfs_filesystem, read_freebsd_zfs_filesystem,
                 observe_freebsd_veracrypt_md)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('FreeBSD MD observation request exceeds its bound')
 facts=observe_freebsd_veracrypt_md(load_json(raw),{filesystem!r})
 print(json.dumps(facts,sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({{'state':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
