"""Read a FreeBSD FUSE filesystem serial from its admitted native provider."""

import inspect
import os
from pathlib import Path
import platform
import re
import stat
import subprocess

from lurker_lab.common.records import reject_constant, unique_object
from .bundles import load_json
from .freebsd_state import parse_mounts
from .linux_exfat_identity import decode_exfat_boot_sector
from .linux_ntfs_identity import decode_ntfs_boot_sector
from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import mount_unescape
from .pkg_guard import boot_fields, boot_matches, guard_owner, root_path


FREEBSD_FUSE_FILESYSTEMS = ('exfat', 'ntfs')
VERACRYPT_PAYLOAD_BYTES = 536608768


def freebsd_fuse_sector_matches(filesystem, logical_bytes, provider_bytes):
    # mkexfatfs can use 512-byte logical sectors on a 4096-byte GELI mapping.
    return logical_bytes == provider_bytes or (filesystem == 'exfat' and (logical_bytes, provider_bytes) == (512, 4096))


def read_freebsd_fuse_filesystem(path, filesystem, size, sector_bytes):
    if (filesystem not in FREEBSD_FUSE_FILESYSTEMS
            or re.fullmatch(r'/dev/md(?:0|[1-9][0-9]{0,7})(?:\.eli)?', path) is None
            or type(size) is not int or not 512 <= size < 1 << 63
            or sector_bytes not in {512, 4096} or size % sector_bytes):
        raise ValueError('FreeBSD FUSE filesystem requires its admitted MD provider and extent')
    before = os.lstat(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        held = os.fstat(descriptor)
        if (not stat.S_ISCHR(held.st_mode) or held.st_uid != 0 or held.st_mode & 0o002
                or not os.path.samestat(before, held) or before.st_rdev != held.st_rdev):
            raise ValueError('FreeBSD FUSE filesystem lost its original raw provider')
        read = os.pread(descriptor, sector_bytes, 0)
        after = os.lstat(path)
        if (len(read) != sector_bytes or os.pread(descriptor, sector_bytes, 0) != read
                or not os.path.samestat(after, held) or after.st_rdev != held.st_rdev):
            raise ValueError('FreeBSD FUSE filesystem changed during its boot sector read')
        decode = decode_exfat_boot_sector if filesystem == 'exfat' else decode_ntfs_boot_sector
        facts = decode(read[:512], size)
        if not int(facts['filesystem_id'], 16) or not freebsd_fuse_sector_matches(filesystem, facts['sector_bytes'], sector_bytes):
            raise ValueError('FreeBSD FUSE filesystem has a different sector size or lacks a serial')
        return facts
    finally:
        os.close(descriptor)


def observe_freebsd_veracrypt_fuse(request, filesystem):
    if (platform.system() != 'FreeBSD' or filesystem not in FREEBSD_FUSE_FILESYSTEMS or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'mount', 'source'}
            or type(request['schema']) is not int or request['schema'] != 1
            or re.fullmatch(r'/dev/md(?:0|[1-9][0-9]{0,7})', request['source']) is None):
        raise ValueError('FreeBSD VeraCrypt FUSE requires its assigned mount request')
    owner = guard_owner(request['lock'])
    mount, source = request['mount'], request['source']
    target = mount['mountpoint']
    if (re.fullmatch(r'/tmp/lurker-v01-[a-z0-9_]{8}/mnt', target) is None
            or mount['system'] != 'FreeBSD' or mount['source'] != source or mount['filesystem'] != 'fusefs'
            or mount['readonly'] is not False or mount['fsid_authority'] != 'descriptor'
            or mount['root']['uid'] != owner['uid'] or mount['root']['mode'] != 0o40700):
        raise ValueError('FreeBSD VeraCrypt requires its original private writable FUSE mount')

    def read(argv):
        tool = str(root_path(Path(argv[0]).resolve(strict=True)))
        result = subprocess.run([tool, *argv[1:]], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 1024**2:
            raise ValueError('FreeBSD native FUSE mount or provider observation failed')
        return result.stdout

    def check_mount(descriptor):
        rows = parse_mounts(read(['/sbin/mount', '-p']))
        [row] = [value for value in rows if mount_unescape(value['target']) == target
                 or mount_unescape(value['source']) == source]
        if (mount_unescape(row['target']) != target or mount_unescape(row['source']) != source
                or row['type'] != 'fusefs' or set(row['flags']) & {'rw', 'ro'} != {'rw'}
                or mount_root_metadata(os.fstat(descriptor)) != mount['root']
                or mount_root_metadata(os.lstat(target)) != mount['root']):
            raise ValueError('FreeBSD FUSE mount changed while its provider was observed')
        return row

    descriptor = open_mount_directory(target)
    try:
        row = check_mount(descriptor)
        extent = read(['/usr/sbin/diskinfo', source])
        if extent.split()[:4] != [source, '512', str(VERACRYPT_PAYLOAD_BYTES), str(VERACRYPT_PAYLOAD_BYTES // 512)]:
            raise ValueError('FreeBSD VeraCrypt provider has a different native payload extent')
        filesystem_facts = read_freebsd_fuse_filesystem(source, filesystem, VERACRYPT_PAYLOAD_BYTES, 512)
        if read(['/usr/sbin/diskinfo', source]) != extent or check_mount(descriptor) != row:
            raise ValueError('FreeBSD VeraCrypt provider or mount changed during inspection')
        guard_owner(owner)
        return filesystem_facts
    finally:
        os.close(descriptor)


def administrator_freebsd_veracrypt_fuse_source(filesystem):
    if filesystem not in FREEBSD_FUSE_FILESYSTEMS:
        raise ValueError('FreeBSD VeraCrypt requires an admitted FUSE filesystem')
    source = ('import json,os,platform,re,stat,subprocess,sys\nfrom pathlib import Path\n'
              f'FREEBSD_FUSE_FILESYSTEMS={FREEBSD_FUSE_FILESYSTEMS!r}\nVERACRYPT_PAYLOAD_BYTES={VERACRYPT_PAYLOAD_BYTES}\n')
    functions = (unique_object, reject_constant, load_json, boot_fields, boot_matches, guard_owner, root_path,
                 parse_mounts, mount_unescape, open_mount_directory, mount_root_metadata, decode_exfat_boot_sector,
                 decode_ntfs_boot_sector, freebsd_fuse_sector_matches, read_freebsd_fuse_filesystem,
                 observe_freebsd_veracrypt_fuse)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('FreeBSD FUSE observation request exceeds its bound')
 facts=observe_freebsd_veracrypt_fuse(load_json(raw),{filesystem!r})
 print(json.dumps(facts,sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
 print(json.dumps({{'state':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
'''
