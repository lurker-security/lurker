"""Read the original FreeBSD image, MD, GELI, filesystem, and caller mount chain."""

import inspect

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.suites.bundles import load_json
from .freebsd_fuse_filesystem import (FREEBSD_FUSE_FILESYSTEMS, FREEBSD_MD_FILESYSTEM_MOUNTS, decode_freebsd_ext4_filesystem,
                                      decode_freebsd_fuse_filesystem, decode_freebsd_hammer2_filesystem, freebsd_fuse_sector_matches,
                                      freebsd_md_mount_source, read_freebsd_ext4_filesystem, read_freebsd_fuse_filesystem,
                                      read_freebsd_hammer2_filesystem, read_freebsd_md_header)
from .freebsd_geli_identity import freebsd_geli_identity
from .freebsd_geli_profile import decode_geli_smoke_profile, read_geli_smoke_profile
from .freebsd_md_identity import freebsd_md_identity
from .freebsd_state import parse_mounts
from .freebsd_ufs2_identity import freebsd_ufs2_identity
from .freebsd_zfs_identity import (FREEBSD_VAULT_ZFS_POOL, decode_freebsd_zfs_filesystem,
                                  read_freebsd_zfs_filesystem, validate_freebsd_vault_pool)
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, guard_owner, root_directory, root_path


FREEBSD_GELI_FILESYSTEMS = ('ufs1', 'ufs2', *FREEBSD_MD_FILESYSTEM_MOUNTS)


def observe_freebsd_storage(request, query, *, credential='passphrase', filesystem='ufs2'):
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    import stat
    if (filesystem not in FREEBSD_GELI_FILESYSTEMS or os.geteuid() != 0 or platform.system() != 'FreeBSD' or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'image', 'expected_image', 'md', 'mountpoint', 'expected_mount'}
            or type(request['schema']) is not int or request['schema'] != 1):
        raise ValueError('FreeBSD storage admission requires its fixed administrator request')
    owner = guard_owner(request['lock'])
    fuse = filesystem in FREEBSD_FUSE_FILESYSTEMS
    mount_type = FREEBSD_MD_FILESYSTEM_MOUNTS.get(filesystem, 'ufs')
    expected, mounted = request['expected_image'], request['expected_mount']
    gid = pwd.getpwuid(owner['uid']).pw_gid
    if (not isinstance(expected, dict) or set(expected) != {'device', 'inode', 'mode', 'uid', 'gid', 'links', 'bytes'}
            or any(type(value) is not int or not 0 <= value < 2**64 for value in expected.values())
            or expected['uid'] != owner['uid'] or expected['gid'] != gid or expected['mode'] != stat.S_IFREG | 0o600
            or expected['links'] != 1 or expected['bytes'] != 536870912 or not expected['inode']):
        raise ValueError('FreeBSD storage admission requires its original private caller image')
    unit, image, target = request['md'], request['image'], request['mountpoint']
    if not isinstance(unit, str) or re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None:
        raise ValueError('FreeBSD storage admission requires its original MD unit')
    provider = '/dev/' + unit + '.eli'
    mount_source = freebsd_md_mount_source(provider, filesystem)
    for path in (image, target):
        if (not isinstance(path, str) or not path.startswith('/') or str(Path(path)) != path
                or path == '/' or '..' in Path(path).parts or Path(path).is_relative_to('/dev')
                or len(os.fsencode(path)) > 4096 or any(ord(char) < 32 for char in path)):
            raise ValueError('FreeBSD storage paths must be canonical disposable paths')
    mount_fields = {'schema', 'system', 'namespace', 'mount_id', 'fsid_authority', 'root',
                    'source', 'mountpoint', 'filesystem', 'readonly'}
    if filesystem == 'zfs' and isinstance(mounted, dict):
        mount_source = mounted.get('source')
        validate_freebsd_vault_pool(mount_source)
    if (not isinstance(mounted, dict) or set(mounted) != mount_fields
            or type(mounted['schema']) is not int or mounted['schema'] != 1 or mounted['system'] != 'FreeBSD'
            or mounted['namespace'] is not None or mounted['fsid_authority'] != 'descriptor'
            or mounted['source'] != mount_source or mounted['mountpoint'] != target
            or mounted['filesystem'] != mount_type or mounted['readonly'] is not False
            or not isinstance(mounted['mount_id'], str) or re.fullmatch(r'fsid:[a-f0-9]{16}', mounted['mount_id']) is None
            or not isinstance(mounted['root'], dict) or set(mounted['root']) != {'device', 'inode', 'mode', 'uid', 'gid'}
            or any(type(value) is not int or not 0 <= value < 2**64 for value in mounted['root'].values())
            or mounted['root']['uid'] != owner['uid'] or mounted['root']['gid'] != gid
            or mounted['root']['mode'] != stat.S_IFDIR | 0o700):
        raise ValueError('FreeBSD storage requires its held private writable caller mount')
    tools = ['/sbin/geom', '/sbin/mount']
    if mount_type == 'ufs':
        tools.append('/sbin/dumpfs')
    elif filesystem == 'hammer2':
        tools.append('/usr/local/sbin/hammer2')
    elif filesystem == 'zfs':
        tools.extend(('/sbin/zpool', '/sbin/zfs'))
    for path in tools:
        root_path(Path(path).resolve(strict=True))
    def output(argv):
        value = query(argv)
        if (type(value.get('exit')) is not int or value['exit'] != 0 or value.get('stderr')
                or not isinstance(value.get('stdout'), bytes) or len(value['stdout']) > 1024**2):
            raise ValueError('FreeBSD storage native read-only observation refused')
        return value['stdout'].decode('utf-8', 'strict')
    def mount_row():
        rows = parse_mounts(output(['/sbin/mount', '-p']))
        selected = [row for row in rows if mount_unescape(row['target']) == target
                    or mount_unescape(row['source']) in {provider, mount_source}]
        if (len(selected) != 1 or mount_unescape(selected[0]['target']) != target
                or mount_unescape(selected[0]['source']) != mount_source
                or selected[0]['type'] != mount_type or set(selected[0]['flags']) & {'ro', 'rw'} != {'rw'}):
            raise ValueError('FreeBSD mounted source or native writable flags changed')
        return selected[0]
    def node(path):
        info = os.lstat(path)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o002 or not info.st_rdev:
            raise ValueError('FreeBSD storage provider lacks its native character-device identity')
        return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode, 'rdevice': info.st_rdev}
    parent = open_mount_directory(str(Path(image).parent))
    source = directory = None
    try:
        source = os.open(Path(image).name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        directory = open_mount_directory(target)
        if (storage_source_record(os.fstat(source)) != expected
                or json_bytes(mount_root_metadata(os.fstat(directory))) != json_bytes(mounted['root'])):
            raise ValueError('FreeBSD source or mounted root differs from its original held identity')
        def chain():
            row = mount_row()
            md = freebsd_md_identity(output(['/sbin/geom', 'md', 'list', unit]), unit, expected)
            geli = freebsd_geli_identity(output(['/sbin/geom', 'eli', 'list', unit + '.eli']), unit, expected['bytes'])
            md_node, geli_node = node('/dev/' + unit), node(provider)
            if filesystem == 'ext4':
                facts = read_freebsd_ext4_filesystem(geli['path'], geli['bytes'], geli['sector_bytes'])
                if node(geli['path']) != geli_node or geli_node['rdevice'] != mounted['root']['device']:
                    raise ValueError('FreeBSD ext4 identity differs from the held mount or GELI provider')
            elif filesystem == 'hammer2':
                facts = read_freebsd_hammer2_filesystem(provider, target, geli['bytes'], output)
                if node(provider) != geli_node:
                    raise ValueError('FreeBSD HAMMER2 provider changed during DATA identity observation')
            elif filesystem == 'zfs':
                facts = read_freebsd_zfs_filesystem(mount_source, geli['bytes'], output, geli=True)
                if facts['vdev'] != provider or node(provider) != geli_node:
                    raise ValueError('FreeBSD ZFS pool uses a different GELI provider')
            elif fuse:
                # fstyp makes short reads that 4096-byte GELI providers reject.
                # The aligned reader checks the filesystem signature and geometry.
                facts = read_freebsd_fuse_filesystem(geli['path'], filesystem, geli['bytes'], geli['sector_bytes'])
                if node(geli['path']) != geli_node:
                    raise ValueError('FreeBSD GELI provider changed during its boot sector read')
            else:
                facts = freebsd_ufs2_identity(output(['/sbin/dumpfs', '-s', mounted['source']]), geli['bytes'], filesystem=filesystem)
                if facts['mount_id'] != mounted['mount_id'] or geli_node['rdevice'] != mounted['root']['device']:
                    raise ValueError('FreeBSD UFS identity differs from the held mount or GELI provider')
            return {'md': md, 'geli': geli, filesystem: facts, 'mount_row': row,
                    'md_node': md_node, 'geli_node': geli_node,
                    'profile': read_geli_smoke_profile(source, credential=credential)}
        observed = chain()
        guard_owner(owner)
        if (json_bytes(chain()) != json_bytes(observed) or storage_source_record(os.fstat(source)) != expected
                or storage_source_record(os.stat(Path(image).name, dir_fd=parent, follow_symlinks=False)) != expected
                or json_bytes(mount_root_metadata(os.fstat(directory))) != json_bytes(mounted['root'])):
            raise ValueError('FreeBSD encrypted storage chain changed during native observation')
        current_parent = open_mount_directory(str(Path(image).parent))
        current_mount = None
        try:
            current_mount = open_mount_directory(target)
            if (storage_source_record(os.stat(Path(image).name, dir_fd=current_parent, follow_symlinks=False)) != expected
                    or json_bytes(mount_root_metadata(os.fstat(current_mount))) != json_bytes(mounted['root'])):
                raise ValueError('FreeBSD storage paths no longer bind their original held objects')
        finally:
            if current_mount is not None: os.close(current_mount)
            os.close(current_parent)
        return {'schema': 1, 'system': 'FreeBSD', 'boot': owner['boot'], 'image': image,
                'source': expected, 'mount': mounted, **observed}
    finally:
        if directory is not None: os.close(directory)
        if source is not None: os.close(source)
        os.close(parent)


def freebsd_storage_observation(request, *, credential='passphrase', filesystem='ufs2'):
    from pathlib import Path
    import uuid
    owner = guard_owner(request['lock'])
    base = root_directory('/srv/build/lurker/protected/lab/freebsd-storage-observers', 0o755)
    journal = root_directory(base / (owner['token'] + '-' + uuid.uuid4().hex))
    sequence = 0
    def query(argv):
        nonlocal sequence
        sequence += 1
        value = native_query(journal, 'read-' + str(sequence), argv, timeout=60, limit=1024**2)
        return {'exit': value['exit'], 'stdout': Path(value['stdout']['path']).read_bytes(),
                'stderr': Path(value['stderr']['path']).read_bytes()}
    return observe_freebsd_storage(request, query, credential=credential, filesystem=filesystem)


def administrator_freebsd_storage_source(*, credential='passphrase', filesystem='ufs2'):
    if credential not in ('passphrase', 'keyfile') or filesystem not in FREEBSD_GELI_FILESYSTEMS:
        raise ValueError('FreeBSD storage observer requires a fixed credential and filesystem')
    functions = (unique_object, reject_constant, json_bytes, load_json, root_path, root_directory,
                 boot_fields, boot_matches, guard_owner, open_mount_directory, mount_root_metadata,
                 storage_source_record, parse_mounts, mount_unescape, freebsd_md_identity,
                 freebsd_geli_identity, freebsd_ufs2_identity, decode_geli_smoke_profile, read_geli_smoke_profile,
                 decode_exfat_boot_sector, decode_ext4_superblock, decode_ntfs_boot_sector, freebsd_fuse_sector_matches, decode_freebsd_fuse_filesystem,
                 freebsd_md_mount_source, read_freebsd_md_header, read_freebsd_fuse_filesystem,
                 decode_freebsd_ext4_filesystem, decode_freebsd_hammer2_filesystem, read_freebsd_ext4_filesystem, read_freebsd_hammer2_filesystem,
                 decode_zfs_pool, validate_freebsd_vault_pool, decode_freebsd_zfs_filesystem, read_freebsd_zfs_filesystem,
                 NativeProbeTimeout, native_query, observe_freebsd_storage, freebsd_storage_observation)
    source = 'import json,os,re,stat,sys,time\nfrom pathlib import Path\n_probe_children=[]\n'
    source += f'FREEBSD_FUSE_FILESYSTEMS={FREEBSD_FUSE_FILESYSTEMS!r}\nFREEBSD_GELI_FILESYSTEMS={FREEBSD_GELI_FILESYSTEMS!r}\n'
    source += f'FREEBSD_MD_FILESYSTEM_MOUNTS={FREEBSD_MD_FILESYSTEM_MOUNTS!r}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
    source += f'FREEBSD_VAULT_ZFS_POOL={FREEBSD_VAULT_ZFS_POOL!r}\n'
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '\nFREEBSD_CREDENTIAL=' + repr(credential) + '\n'
    source += 'FREEBSD_INNER_FILESYSTEM=' + repr(filesystem) + '\n'
    source += '''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('FreeBSD storage request exceeds its bound')
 print(json.dumps(freebsd_storage_observation(load_json(raw),credential=FREEBSD_CREDENTIAL,filesystem=FREEBSD_INNER_FILESYSTEM),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    if len(source.encode()) >= 128*1024:
        raise ValueError('FreeBSD storage observer source exceeds its bound')
    return source
