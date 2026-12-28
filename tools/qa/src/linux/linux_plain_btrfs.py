"""Create and retire a plain native Linux backing image for a directory vault."""

import hashlib
import inspect
import os
from pathlib import Path
import pwd
import re
import shutil

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.planning.catalog import LINUX
from lurker_lab.suites.storage.encrypted_control import encrypted_control_unreferenced
from .linux_apfs_identity import apfs_object_checksum, decode_apfs_superblock
from .linux_guard import guard_owner, root_directory, root_path, save_record
from .linux_loop_identity import administrator_loop_source, observe_linux_loop, storage_source_record
from .linux_btrfs_identity import decode_btrfs_identity, linux_btrfs_identity
from .linux_exfat_identity import decode_exfat_boot_sector
from .linux_ext4_identity import decode_ext4_superblock
from .linux_hammer2_identity import decode_hammer2_superblock, hammer2_header_crc
from .linux_ntfs_identity import NTFS_MOUNTS, decode_ntfs_boot_sector
from .linux_state import mount_inventory
from .linux_ufs1_identity import decode_ufs1_superblock
from .linux_xfs_identity import decode_xfs_superblock
from .linux_zfs_identity import decode_zfs_pool, protected_zfs_tool, read_linux_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity, mount_unescape
from lurker_lab.suites.storage.storage_native_command import storage_native_command


PLAIN_BASE = Path('/srv/build/lurker/protected/lab/plain-btrfs')
IMAGE_BYTES = 512 * 1024**2
FORMATTERS = {'btrfs': ('mkfs.btrfs', '-q'), 'ext4': ('mkfs.ext4', '-q', '-F', '-t', 'ext4'),
              'xfs': ('mkfs.xfs', '-q', '-f'), 'exfat': ('mkfs.exfat',), 'ntfs': ('mkntfs', '-F', '-Q'),
              'hammer2': ('newfs_hammer2', '-L', 'DATA'), 'apfs': ('mkapfs',)}
DIRECTORY_FILESYSTEMS = (*FORMATTERS, 'zfs', 'ufs1', 'ufs2')
PROJECTED_OWNERS = ('exfat', 'ntfs')


def plain_tool(name):
    system_paths = '/usr/sbin:/usr/bin:/sbin:/bin'
    if name in {'newfs_hammer2', 'mkapfs'}:
        system_paths = '/usr/local/sbin:/usr/local/bin:' + system_paths
    path = shutil.which(name, path=system_paths)
    if path is None:
        raise ValueError(f'Plain Linux backing requires the native {name} tool')
    # The openSUSE fuse3 package assigns the trusted group to this helper.
    if name == 'fusermount3' and path == '/usr/bin/fusermount3':
        helper = Path(path)
        root_path(helper.parent, directory=True)
        info = helper.lstat()
        if info.st_uid == 0 and info.st_mode == 0o104755 and info.st_nlink == 1:
            return path
    return str(root_path(Path(path).resolve(strict=True), single=False))


def plain_mount_row(mountpoint):
    rows = mount_inventory(Path('/proc/self/mountinfo').read_text())
    selected = [row for row in rows if mount_unescape(row['mountpoint']) == mountpoint]
    if len(selected) > 1:
        raise ValueError('Plain Btrfs backing has stacked native mounts')
    return selected[0] if selected else None


def plain_block_identity(claim, mount, loop, filesystem):
    loop_device = f"{os.major(loop['block_device'])}:{os.minor(loop['block_device'])}"
    # HAMMER2 uses an anonymous superblock for the held mount. The observed
    # whole loop still has to supply the original backing image.
    anonymous_hammer2 = (filesystem == 'hammer2'
                         and re.fullmatch(r'0:[1-9][0-9]*', mount['filesystem_device']) is not None
                         and mount['source'] == loop['loop'])
    if mount['filesystem_device'] != loop_device and not anonymous_hammer2:
        raise ValueError('Plain Linux mount uses a different whole loop device')
    decoder, offset, size = {'ext4': (decode_ext4_superblock, 1024, 1024), 'xfs': (decode_xfs_superblock, 0, 512),
                             'exfat': (decode_exfat_boot_sector, 0, 512), 'ntfs': (decode_ntfs_boot_sector, 0, 512),
                             'hammer2': (decode_hammer2_superblock, 0, 512),
                             'apfs': (decode_apfs_superblock, 0, 4096),
                             'ufs1': (plain_ufs1_geometry, 8192, 1376)}[filesystem]
    source = Path(claim['image'])
    parent = open_mount_directory(str(source.parent))
    try:
        descriptor = os.open(source.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            if storage_source_record(os.fstat(descriptor)) != claim['source']:
                raise ValueError('Plain Linux superblock source differs from the assigned image')
            observed = decoder(os.pread(descriptor, size, offset), loop['bytes'])
            if (storage_source_record(os.fstat(descriptor)) != claim['source']
                    or storage_source_record(os.stat(source.name, dir_fd=parent, follow_symlinks=False)) != claim['source']):
                raise ValueError('Plain Linux superblock source changed during observation')
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)
    return observed


def plain_ufs1_geometry(packet, image_bytes):
    known = decode_ufs1_superblock(packet)
    byte_order = 'little' if packet[-4:] == b'\x54\x19\x01\x00' else 'big'
    # In the UFS1 superblock, fs_old_size counts filesystem fragments.
    fragments = int.from_bytes(packet[36:40], byte_order)
    extent = fragments * known['fragment_bytes']
    if not 8192 + len(packet) < extent <= image_bytes:
        raise ValueError('Plain UFS1 superblock does not fit its assigned image')
    return known | {'filesystem_bytes': extent}


def plain_zfs_name(claim):
    return 'lurker_qa_' + claim['transaction']


def plain_zfs_present(pool):
    import subprocess

    result = subprocess.run([protected_zfs_tool('zpool'), 'list', '-H', '-o', 'name'], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10, check=False,
                            env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    if result.returncode != 0 or result.stderr or len(result.stdout) > 16384:
        raise ValueError('Plain OpenZFS pool inventory is unavailable')
    return pool in result.stdout.decode('ascii', 'strict').splitlines()


def plain_zfs_observation(claim, row):
    pool = plain_zfs_name(claim)
    rows = mount_inventory(Path('/proc/self/mountinfo').read_text())
    related = [mount for mount in rows if mount['filesystem'] == 'zfs'
               and mount_unescape(mount['source']).split('/', 1)[0].split('@', 1)[0] == pool]
    if related != ([] if row is None else [row]):
        raise ValueError('Plain OpenZFS has an unassigned root or dataset mount')
    image = Path(claim['image'])
    if storage_source_record(image.lstat()) != claim['source']:
        raise ValueError('Plain OpenZFS has a different original backing image')
    observed = read_linux_zfs_pool(pool, str(image), claim['source']['bytes'], mounted=row is not None)
    if storage_source_record(image.lstat()) != claim['source'] or plain_mount_row(claim['mountpoint']) != row:
        raise ValueError('Plain OpenZFS changed during its original vdev observation')
    return observed


def plain_backing_observation(claim, row, kind='btrfs', *, native_filesystem=None, require_private_root=True,
                             allow_readonly=False):
    native_filesystem = native_filesystem or kind
    if kind == 'ntfs':
        native_filesystem = NTFS_MOUNTS[native_filesystem]
    source = mount_unescape(row['source'])
    readonly = allow_readonly and kind == 'ufs1' and 'ro' in row['options']
    if (row['filesystem'] != native_filesystem or row['root'] != '/'
            or not {('ro' if readonly else 'rw'), 'nodev', 'nosuid', 'noexec'} <= set(row['options'])
            or kind == 'ufs1' and [option for option in row['super_options'] if option.startswith('ufstype=')] != ['ufstype=44bsd']):
        raise ValueError('Plain backing is not the assigned writable filesystem root')
    descriptor = open_mount_directory(claim['mountpoint'])
    try:
        mount = linux_mount_identity(claim['mountpoint'], descriptor)
        ownership = (mount['root']['uid'] == claim['lock']['uid'] and mount['root']['gid'] == claim['gid']
                     and (not require_private_root or mount['root']['mode'] == 0o40700)
                     if kind in PROJECTED_OWNERS else mount['root']['uid'] == 0)
        if (mount['source'] != source or mount['filesystem'] != native_filesystem or mount['readonly'] is not readonly
                or mount['mount_id'] != str(row['id']) or not ownership):
            raise ValueError('Held backing directory differs from the assigned native mount row')
        if kind == 'zfs':
            if source != plain_zfs_name(claim):
                raise ValueError('Plain OpenZFS mounted a different pool')
            filesystem = plain_zfs_observation(claim, row)
            if linux_mount_identity(claim['mountpoint'], descriptor) != mount:
                raise ValueError('Plain OpenZFS backing changed during observation')
            return {'mount': mount, 'filesystem': filesystem}
        request = {'schema': 1, 'lock': claim['lock'], 'image': claim['image'],
                   'expected_image': claim['source'], 'loop': source}
        loop = observe_linux_loop(request, live_payload=True)
        if kind == 'btrfs':
            filesystem = linux_btrfs_identity(descriptor, expected_loop=loop['loop'])
            extent_matches = filesystem['device_bytes'] == loop['bytes']
        else:
            filesystem = plain_block_identity(claim, mount, loop, kind)
            extent_matches = 0 < filesystem['filesystem_bytes'] <= loop['bytes']
        if (loop['readonly'] and not readonly) or not loop['autoclear'] or not extent_matches:
            raise ValueError('Plain Linux backing extent or loop release policy changed')
        if (linux_mount_identity(claim['mountpoint'], descriptor) != mount
                or kind != 'btrfs' and observe_linux_loop(request, live_payload=True) != loop):
            raise ValueError('Plain Linux backing changed during observation')
    finally:
        os.close(descriptor)
    return {'mount': mount, 'loop': loop, 'filesystem': {name: value for name, value in filesystem.items() if name != 'bytes_used'}}


def plain_login_directory(claim, observed):
    directory = Path(claim['mountpoint']) / 'data'
    info = directory.lstat()
    if (info.st_mode != 0o40700 or info.st_dev != observed['mount']['root']['device']
            or info.st_uid != claim['lock']['uid'] or info.st_gid != claim['gid']):
        raise ValueError('Plain Linux data directory changed its caller or filesystem identity')
    return {'path': str(directory), **mount_root_metadata(info)}


def plain_ufs1_formatter(record):
    if not isinstance(record, dict) or set(record) != {'path', 'sha256'} or not all(isinstance(value, str) for value in record.values()):
        raise ValueError('Plain UFS1 requires the verified formatter path and digest')
    path = Path(record['path'])
    if not path.is_absolute() or path.name != 'makefs-freebsd' or not re.fullmatch('[a-f0-9]{64}', record['sha256']):
        raise ValueError('Plain UFS1 formatter identity is invalid')
    return path


def plain_empty_underlay(claim):
    mountpoint = Path(claim['mountpoint'])
    if plain_mount_row(claim['mountpoint']) is not None:
        raise ValueError('Plain Linux backing still has a native mount')
    if mount_root_metadata(mountpoint.lstat()) != claim['underlay'] or any(mountpoint.iterdir()):
        raise ValueError('Plain Linux backing changed its original empty underlay')
    if storage_source_record(Path(claim['image']).lstat()) != claim['source']:
        raise ValueError('Plain Linux backing file changed its original identity')


def plain_ntfs_release(claim, backing):
    import time

    # NTFS-3G can finish closing the loop after umount returns. Close each
    # observation descriptor before sleeping so our probe cannot hold it open.
    loop, mount = backing['loop'], backing['mount']
    source = claim['source']
    if (mount['filesystem'] != 'fuseblk' or mount['mountpoint'] != claim['mountpoint']
            or mount['source'] != loop['loop'] or loop['autoclear'] is not True
            or loop['boot'] != claim['lock']['boot'] or loop['image'] != claim['image']
            or loop['source'] != source or (loop['device'], loop['inode']) != (source['device'], source['inode'])):
        raise ValueError('Plain NTFS-3G backing lacks its original autoclearing loop identity')
    request = {'schema': 1, 'lock': claim['lock'], 'image': claim['image'],
               'expected_image': source, 'loop': loop['loop']}
    deadline = time.monotonic() + 2
    while (current := observe_linux_loop(request, live_payload=True, allow_unbound=True)) is not None:
        if current != loop:
            raise ValueError('Plain NTFS-3G loop changed while waiting for automatic release')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError('Plain NTFS-3G image remains attached to its original autoclearing loop')
        time.sleep(min(0.05, remaining))
        plain_empty_underlay(claim)
    release = encrypted_control_unreferenced(claim)
    if observe_linux_loop(request, live_payload=True, allow_unbound=True) is not None:
        raise ValueError('Plain NTFS-3G loop was reattached during the reference scan')
    return release


def plain_btrfs_operation(request, *, filesystem='btrfs', native_filesystem=None, ufs1_formatter=None):
    import fcntl
    import json

    native_filesystem = plain_native_filesystem(filesystem, native_filesystem)
    kernel_ntfs = native_filesystem in {'ntfs', 'ntfs3'}
    actions = {'prepare', 'observe', 'retire'}
    fields = {'schema', 'lock', 'transaction', 'action'}
    resume_ntfs = isinstance(request, dict) and request.get('action') == 'resume-ntfs'
    if resume_ntfs and native_filesystem == 'ntfs-3g':
        fields.add('original')
        actions.add('resume-ntfs')
    if (not isinstance(request, dict) or set(request) != fields
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('Plain Linux backing requires its fixed machine lock and transaction')
    owner = guard_owner(request['lock'])
    action = 'retire' if resume_ntfs else request['action']
    transaction = request['transaction']
    if filesystem == 'ufs1' and owner['host_id'] not in LINUX:
        raise ValueError('Plain UFS1 backing requires an assigned host')
    base = PLAIN_BASE if filesystem == 'btrfs' else PLAIN_BASE.with_name('plain-' + filesystem)
    prefix = base / transaction
    if action == 'prepare':
        mount = plain_tool('mount')
        if filesystem == 'ufs1':
            path = plain_ufs1_formatter(ufs1_formatter)
            formatter = root_path(path.resolve(strict=True), single=False)
            with formatter.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != ufs1_formatter['sha256']:
                    raise ValueError('Plain UFS1 formatter differs from its admitted bytes')
        elif filesystem == 'zfs':
            formatter = protected_zfs_tool('zpool')
        else:
            program, *format_options = FORMATTERS[filesystem]
            formatter = plain_tool(program)
        capacity = os.statvfs(base.parent)
        available = capacity.f_bavail * capacity.f_frsize
        if available < IMAGE_BYTES:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(base.parent),
                    'required_bytes': IMAGE_BYTES, 'available_bytes': available}
        root_directory(base, 0o755)
        prefix.mkdir(mode=0o700)
        if filesystem != 'ntfs':
            prefix.chmod(0o711)
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(journal / 'guard')
        claim_path, opened_path, retired_path = (journal / name for name in ('claim.json', 'mounted.json', 'retired.json'))
        mountpoint, image = prefix / 'backing', journal / 'backing.img'
        original = None
        if action == 'prepare':
            mountpoint.mkdir(mode=0o700)
            gid = pwd.getpwuid(owner['uid']).pw_gid
            source = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(source, IMAGE_BYTES)
                os.fchown(source, owner['uid'], gid)
                os.fsync(source)
                identity = storage_source_record(os.fstat(source))
            finally:
                os.close(source)
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': identity,
                     'mountpoint': str(mountpoint), 'underlay': mount_root_metadata(mountpoint.lstat()), 'gid': gid}
            save_record(claim_path, claim)
            if filesystem == 'ufs1':
                seed = root_directory(journal / 'seed')
                format_args = ['-t', 'ffs', '-B', 'little', '-o', 'version=1,bsize=32768,fsize=4096',
                               '-s', str(IMAGE_BYTES), str(image), str(seed)]
            elif filesystem == 'zfs':
                format_args = ['create', '-m', 'legacy', '-o', 'cachefile=none', '-O', 'canmount=noauto',
                               plain_zfs_name(claim), str(image)]
            else:
                format_args = [*format_options, str(image)]
            storage_native_command(journal, 'format-' + filesystem, [str(formatter), *format_args],
                                   allow_executable_hardlinks=True)
            mount_options = 'nodev,nosuid,noexec' if filesystem == 'zfs' else 'loop,nodev,nosuid,noexec'
            if filesystem == 'ufs1':
                seed.rmdir()
                mount_options += ',ufstype=44bsd'
            if filesystem == 'apfs':
                mount_options += ',readwrite'
            if filesystem in PROJECTED_OWNERS:
                mount_options += f",uid={owner['uid']},gid={gid},umask=0077"
            mount_command = [mount, '-i'] if kernel_ntfs or filesystem in {'hammer2', 'apfs'} else [mount]
            mount_source = plain_zfs_name(claim) if filesystem == 'zfs' else str(image)
            storage_native_command(journal, 'mount-' + filesystem, [*mount_command, '-t', native_filesystem, '-o', mount_options,
                                                                    mount_source, str(mountpoint)])
            if kernel_ntfs:
                # The kernel can give a fresh NTFS root mode 0777 despite dmask.
                # Publish access only after the root and the data directory are private.
                mountpoint.chmod(0o700)
        else:
            claim = load_json(root_path(claim_path).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction
                    or claim['image'] != str(image) or claim['mountpoint'] != str(mountpoint)):
                raise ValueError(f'Plain {filesystem} directory differs from its original transaction')
            if opened_path.exists():
                original = load_json(root_path(opened_path).read_bytes())
            if resume_ntfs:
                if (not isinstance(original, dict) or original['status'] != 'ready'
                        or original['transaction'] != transaction or original['backing']['mount']['filesystem'] != 'fuseblk'
                        or json.dumps(original, sort_keys=True) != json.dumps(request['original'], sort_keys=True)):
                    raise ValueError('Retained NTFS-3G backing differs from the original ready record')
                if plain_mount_row(claim['mountpoint']) is not None:
                    raise ValueError('Retained NTFS-3G backing has a current mount')
            if action == 'retire' and retired_path.exists():
                receipt = load_json(root_path(retired_path).read_bytes())
                if (os.path.lexists(image) or os.path.lexists(mountpoint)
                        or receipt['transaction'] != transaction or receipt['status'] != 'retired'):
                    raise ValueError(f'Retired {filesystem} backing reappeared or its receipt changed')
                if resume_ntfs and (receipt['release']['kernel_loops'] != 0 or receipt['release']['process_references'] != 0):
                    raise ValueError('Retired NTFS-3G backing lacks a clean release record')
                guard_owner(owner)
                return receipt
        if storage_source_record(image.lstat()) != claim['source']:
            raise ValueError(f'Plain {filesystem} backing file changed its original identity')
        # A retry of an already unmounted fixture never has authority to unmount.
        row = None if resume_ntfs else plain_mount_row(claim['mountpoint'])
        if action == 'retire':
            observation = original['backing'] if original is not None else None
            if (filesystem == 'ntfs' and observation is not None
                    and observation['mount']['filesystem'] != NTFS_MOUNTS[native_filesystem]):
                raise ValueError('Plain NTFS backing differs from the original driver')
            if native_filesystem == 'ntfs-3g' and observation is None and prefix.lstat().st_mode != 0o40700:
                raise ValueError('Published NTFS-3G backing lost its original mount record')
            if row is not None:
                unpublished = filesystem == 'ntfs' and not opened_path.exists() and prefix.lstat().st_mode == 0o40700
                observation = plain_backing_observation(claim, row, filesystem, native_filesystem=native_filesystem,
                                                       require_private_root=not unpublished, allow_readonly=original is None)
                if original is not None and original['backing'] != observation:
                    raise ValueError(f'Plain {filesystem} backing changed before its ordinary unmount')
                if filesystem != 'zfs':
                    storage_native_command(journal, 'unmount-' + filesystem, [plain_tool('umount'), str(mountpoint)])
            if filesystem == 'zfs':
                pool = plain_zfs_name(claim)
                if plain_zfs_present(pool):
                    if row is None:
                        plain_zfs_observation(claim, None)
                    storage_native_command(journal, 'export-zfs', [protected_zfs_tool('zpool'), 'export', pool],
                                           allow_executable_hardlinks=True)
                if plain_zfs_present(pool):
                    raise ValueError('Plain OpenZFS pool remains imported after ordinary export')
            plain_empty_underlay(claim)
            if native_filesystem == 'ntfs-3g' and observation is not None:
                release = plain_ntfs_release(claim, observation)
            else:
                release = encrypted_control_unreferenced(claim)
            guard_owner(owner)
            plain_empty_underlay(claim)
            image.unlink()
            mountpoint.rmdir()
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, receipt)
        else:
            if row is None:
                raise ValueError('Plain Btrfs backing has no native mount')
            backing = plain_backing_observation(claim, row, filesystem, native_filesystem=native_filesystem)
            if action == 'prepare':
                if filesystem in {'ufs1', 'hammer2', 'apfs'}:
                    mountpoint.chmod(0o711)
                    backing = plain_backing_observation(claim, row, filesystem, native_filesystem=native_filesystem)
                directory = mountpoint / 'data'
                directory.mkdir(mode=0o700)
                if native_filesystem not in {'exfat', 'ntfs-3g'}:
                    os.chown(directory, owner['uid'], claim['gid'])
                if kernel_ntfs:
                    directory.chmod(0o700)
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'ready',
                       'backing': backing, 'directory': plain_login_directory(claim, backing)}
            if action == 'prepare':
                save_record(opened_path, receipt)
                if filesystem == 'ntfs':
                    prefix.chmod(0o711)
            elif receipt != original:
                raise ValueError('Plain Btrfs backing differs from its original mounted identity')
        guard_owner(owner)
        return receipt
    finally:
        os.close(descriptor)


def plain_native_filesystem(filesystem, native_filesystem):
    native_filesystem = native_filesystem or filesystem
    allowed = {'ntfs': NTFS_MOUNTS, 'ufs1': {'ufs'}}.get(filesystem, {filesystem})
    if filesystem not in set(DIRECTORY_FILESYSTEMS) - {'ufs2'} or native_filesystem not in allowed:
        raise ValueError('Plain Linux backing filesystem is not assigned')
    return native_filesystem


def administrator_plain_btrfs_source(filesystem='btrfs', *, native_filesystem=None, ufs1_formatter=None):
    native_filesystem = plain_native_filesystem(filesystem, native_filesystem)
    if filesystem == 'ufs1':
        plain_ufs1_formatter(ufs1_formatter)
    elif ufs1_formatter is not None:
        raise ValueError('Only the UFS1 route accepts a verified UFS formatter')
    source = administrator_loop_source().split('\ntry:\n raw=', 1)[0]
    source += '\nimport hashlib,os,pwd,re,shutil\nfrom pathlib import Path\n_storage_children=[]\n'
    source += f'PLAIN_BASE=Path({str(PLAIN_BASE)!r})\nIMAGE_BYTES={IMAGE_BYTES}\nFORMATTERS={FORMATTERS!r}\n'
    source += f'NTFS_MOUNTS={NTFS_MOUNTS!r}\n'
    source += f'PROJECTED_OWNERS={PROJECTED_OWNERS!r}\nLINUX={tuple(sorted(LINUX))!r}\nDIRECTORY_FILESYSTEMS={DIRECTORY_FILESYSTEMS!r}\n'
    functions = (
        root_directory, save_record, mount_root_metadata, mount_inventory, mount_unescape, linux_mount_identity,
        decode_btrfs_identity, linux_btrfs_identity, storage_native_command, encrypted_control_unreferenced,
        plain_tool, plain_mount_row, plain_backing_observation, plain_login_directory, plain_native_filesystem,
        plain_ufs1_formatter, plain_empty_underlay, plain_ntfs_release, plain_btrfs_operation)
    if filesystem != 'btrfs':
        functions += (decode_ext4_superblock, decode_xfs_superblock, decode_exfat_boot_sector, decode_ntfs_boot_sector,
                      hammer2_header_crc, decode_hammer2_superblock, apfs_object_checksum, decode_apfs_superblock,
                      decode_ufs1_superblock, plain_ufs1_geometry,
                      plain_block_identity)
    if filesystem == 'zfs':
        functions += (decode_zfs_pool, protected_zfs_tool, read_linux_zfs_pool, plain_zfs_name, plain_zfs_observation, plain_zfs_present)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += f'''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('Plain Linux backing request exceeds its size bound')
 print(json.dumps(plain_btrfs_operation(load_json(raw), filesystem={filesystem!r}, native_filesystem={native_filesystem!r},
                                      ufs1_formatter={ufs1_formatter!r}),
                  sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({{'schema':1,'status':'refused','problem':str(error)}}),flush=True)
 raise SystemExit(1)
'''
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('Plain Linux backing administrator program exceeds its byte limit')
    return source
