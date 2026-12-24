"""Assign a verified plain FreeBSD filesystem image to one directory test."""

import inspect
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import uuid

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .freebsd_fstat import freebsd_fstat_empty
from .freebsd_geli_profile import freebsd_geli_image_bytes
from .freebsd_md_backing import freebsd_md_backing
from .freebsd_md_identity import freebsd_md_identity, freebsd_md_units
from .freebsd_state import parse_mounts
from .freebsd_storage_release import freebsd_storage_unreferenced, require_released_native_sessions
from .freebsd_ufs2_identity import freebsd_ufs2_identity
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID, plain_hammer2_data
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import (boot_fields, boot_matches, confirmed_pkg_handoff, guard_owner, pkg_boot_identity,
                        root_directory, root_path)


PLAIN_BASE = Path('/srv/build/lurker/protected/lab/plain-ufs2')
IMAGE_BYTES = 512 * 1024**2
HAMMER2_IMAGE_BYTES = 1024**3
FREEBSD_FUSE_BACKINGS = {
    'exfat': (('/usr/local/sbin/mkfs.exfat',), '/usr/local/sbin/mount.exfat'),
    'ntfs': (('/usr/local/sbin/mkntfs', '-Q'), '/usr/local/bin/ntfs-3g'),
}
FREEBSD_EXT4_FORMAT = ('/usr/local/sbin/mkfs.ext4', '-F', '-b', '4096', '-O', '^has_journal')
FREEBSD_PLAIN_BACKINGS = ('ufs1', 'ufs2', 'ext4', 'hammer2', 'zfs', *FREEBSD_FUSE_BACKINGS)


def plain_md(claim, output):
    image = Path(claim['image'])
    if storage_source_record(image.lstat()) != claim['source']:
        raise ValueError('Plain FreeBSD backing file changed its original identity')
    unit = claim['unit']
    if re.fullmatch(r'md(?:0|[1-9][0-9]{0,7})', unit) is None:
        raise ValueError('Plain FreeBSD backing requires its original memory disk')
    return freebsd_md_identity(output(['/sbin/geom', 'md', 'list', unit]), unit, claim['source'])


def plain_mount_row(point, output):
    rows = parse_mounts(output(['/sbin/mount', '-p']))
    selected = [row for row in rows if mount_unescape(row['target']) == point]
    if len(selected) > 1:
        raise ValueError('Plain FreeBSD backing has stacked native mounts')
    return selected[0] if selected else None


def plain_ufs2_observation(claim, row, output, *, filesystem='ufs2'):
    device = plain_md(claim, output)
    if (row['source'] != device['path'] or row['type'] != 'ufs'
            or set(row['flags']) & {'rw', 'ro'} != {'rw'}):
        raise ValueError('Plain UFS2 native mount differs from its original writable memory disk')
    info = os.lstat(device['path'])
    if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0:
        raise ValueError('Plain UFS2 backing lacks its native character device')
    target = Path(claim['mountpoint'])
    root = mount_root_metadata(target.lstat())
    if root['device'] != info.st_rdev or root['uid'] != 0 or not stat.S_ISDIR(root['mode']):
        raise ValueError('Mounted plain UFS2 root differs from its original native provider')
    superblock = freebsd_ufs2_identity(output(['/sbin/dumpfs', '-s', device['path']]), device['bytes'],
                                      plain=True, filesystem=filesystem)
    if plain_md(claim, output) != device or plain_mount_row(str(target), output) != row:
        raise ValueError('Plain UFS2 backing changed during native observation')
    return {'device': device, 'row': row, 'root': root, 'superblock': superblock}


def read_plain_md_bytes(path, size, offset):
    before = os.lstat(path)
    raw = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        held = os.fstat(raw)
        if (not stat.S_ISCHR(held.st_mode) or held.st_uid != 0 or held.st_mode & 0o022
                or (held.st_dev, held.st_ino, held.st_rdev) != (before.st_dev, before.st_ino, before.st_rdev)):
            raise ValueError('Plain FreeBSD backing lost its original native device node')
        return os.pread(raw, size, offset), held.st_rdev
    finally:
        os.close(raw)


def plain_ext4_observation(claim, row, output):
    device = plain_md(claim, output)
    if row['source'] != device['path'] or row['type'] != 'ext2fs' or set(row['flags']) & {'rw', 'ro'} != {'rw'}:
        raise ValueError('Plain ext4 mount differs from its original writable memory disk')
    target = claim['mountpoint']
    mounted = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(mounted))
        data, number = read_plain_md_bytes(device['path'], 1024, 1024)
        superblock = decode_ext4_superblock(data, device['bytes'])
        # Require ext4 extents. FreeBSD's ext2fs driver does not use the journal.
        if not data[0x60] & 0x40 or (superblock['block_bytes'], superblock['filesystem_bytes'],
                                    superblock['has_journal']) != (4096, device['bytes'], False):
            raise ValueError('Plain FreeBSD ext4 has a different extent or journal profile')
        if (root['device'], root['uid'], root['mode']) != (number, 0, 0o40755):
            raise ValueError('Plain ext4 mount root differs from the original native provider')
        if (root != mount_root_metadata(os.lstat(target)) or plain_md(claim, output) != device
                or plain_mount_row(target, output) != row):
            raise ValueError('Plain ext4 mount changed during native observation')
        return {'device': device, 'row': row, 'root': root, 'superblock': superblock}
    finally:
        os.close(mounted)


def plain_hammer2_observation(claim, row, output):
    device = plain_md(claim, output)
    if (row['source'] != device['path'] + '@DATA' or row['type'] != 'hammer2'
            or set(row['flags']) & {'rw', 'ro'} != {'rw'} or device['bytes'] != HAMMER2_IMAGE_BYTES):
        raise ValueError('Plain HAMMER2 mount differs from the original writable DATA provider')
    target = claim['mountpoint']
    mounted = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(mounted))
        tool = ['/usr/local/sbin/hammer2', '-s', target]
        facts = {'filesystem': 'hammer2', 'pfs_fsid': output([*tool, 'pfs-fsid', 'DATA']),
                 'cluster_uuid': output([*tool, 'pfs-clid', 'DATA'])}
        if facts != claim['data'] or (root['uid'], root['mode']) != (0, 0o40755):
            raise ValueError('FreeBSD HAMMER2 DATA differs from its original formatted identity')
        if (root != mount_root_metadata(os.lstat(target)) or plain_md(claim, output) != device
                or plain_mount_row(target, output) != row):
            raise ValueError('Plain HAMMER2 backing changed during native observation')
        return {'device': device, 'row': row, 'root': root, 'superblock': facts}
    finally:
        os.close(mounted)


def plain_zfs_pool(pool, device, output, *, mounted):
    listing = output(['/sbin/zpool', 'list', '-H', '-p', '-o', 'name,guid,size,health', pool])
    topology = output(['/sbin/zpool', 'status', '-LP', pool])
    datasets = output(['/sbin/zfs', 'list', '-H', '-p', '-r', '-t', 'all', '-o', 'name,guid,mountpoint,mounted', pool])
    if output(['/sbin/zpool', 'get', '-H', '-o', 'value', 'cachefile', pool]) != 'none':
        raise ValueError('Plain FreeBSD ZFS pool enabled a system cache file')
    return decode_zfs_pool(pool, device['bytes'], listing + '\n', topology, datasets + '\n',
                           file_vdev=device['path'], mounted=mounted)


def plain_zfs_observation(claim, row, output):
    pool = 'lurker_qa_' + claim['transaction']
    device = plain_md(claim, output)
    if row['source'] != pool or row['type'] != 'zfs' or set(row['flags']) & {'rw', 'ro'} != {'rw'}:
        raise ValueError('Plain ZFS mount differs from the original writable dataset')
    target = claim['mountpoint']
    mounted = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(mounted))
        facts = plain_zfs_pool(pool, device, output, mounted=True)
        if facts != claim['pool'] or (root['uid'], root['mode']) != (0, 0o40755):
            raise ValueError('Plain ZFS root differs from the original pool, dataset, or owner')
        if (root != mount_root_metadata(os.lstat(target)) or plain_md(claim, output) != device
                or plain_mount_row(target, output) != row):
            raise ValueError('Plain ZFS mount changed during native observation')
        return {'device': device, 'row': row, 'root': root, 'superblock': facts}
    finally:
        os.close(mounted)


def plain_fuse_observation(claim, row, output, filesystem):
    device = plain_md(claim, output)
    path = device['path']
    if (row['source'] != path or row['type'] != 'fusefs'
            or set(row['flags']) & {'rw', 'ro'} != {'rw'} or output(['/usr/sbin/fstyp', path]) != filesystem):
        raise ValueError('Plain FreeBSD FUSE mount differs from the original writable memory disk')
    target = claim['mountpoint']
    mounted = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(mounted))
        if (root['uid'] != claim['lock']['uid'] or root['gid'] != claim['gid']
                or root['mode'] != 0o40700):
            raise ValueError('Plain FreeBSD FUSE mount lacks its assigned private login root')
        data, _ = read_plain_md_bytes(path, 512, 0)
        decode = decode_exfat_boot_sector if filesystem == 'exfat' else decode_ntfs_boot_sector
        superblock = decode(data, device['bytes'])
        if (not int(superblock['filesystem_id'], 16) or root != mount_root_metadata(os.lstat(target))
                or plain_md(claim, output) != device or plain_mount_row(target, output) != row):
            raise ValueError('Plain FreeBSD FUSE mount changed during native observation')
        return {'device': device, 'row': row, 'root': root, 'superblock': superblock}
    finally:
        os.close(mounted)


def same_reopened_ufs2(previous, current):
    device = current['backing']['root']['device']
    expected = previous | {'boot': current['boot'],
                           'backing': previous['backing'] | {'root': previous['backing']['root'] | {'device': device}},
                           'directory': previous['directory'] | {'device': device}}
    return current == expected


def plain_ufs2_operation(request, *, filesystem='ufs2', allow_reboot=False):
    import fcntl

    actions = {'prepare', 'observe', 'retire'}
    if allow_reboot:
        actions.add('reopen')
    if (filesystem not in FREEBSD_PLAIN_BACKINGS or (allow_reboot and filesystem != 'ufs2')
            or platform.system() != 'FreeBSD' or not isinstance(request, dict)
            or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('Plain backing requires its fixed FreeBSD machine lock and transaction')
    boot_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **boot_options)
    boot = pkg_boot_identity() if allow_reboot else None
    action, transaction = request['action'], request['transaction']
    base = PLAIN_BASE.with_name('plain-' + filesystem)
    prefix = base / transaction
    pool = 'lurker_qa_' + transaction
    fuse = filesystem in FREEBSD_FUSE_BACKINGS
    image_bytes = HAMMER2_IMAGE_BYTES if filesystem == 'hammer2' else IMAGE_BYTES
    if action == 'prepare':
        capacity = os.statvfs(base.parent)
        available = capacity.f_bavail * capacity.f_frsize
        if available < image_bytes:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(base.parent),
                    'required_bytes': image_bytes, 'available_bytes': available}
        root_directory(base, 0o755)
        # The login opens each parent directory when it verifies the native mount.
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(journal / 'guard', single=True)
        log = root_directory(journal / (action + '-' + uuid.uuid4().hex))
        sequence = 0

        def query(argv):
            nonlocal sequence
            sequence += 1
            root_path(Path(argv[0]).resolve(strict=True))
            observed = native_query(log, str(sequence) + '-native', argv, timeout=55, limit=32 * 1024**2)
            return {'exit': observed['exit'], 'stdout': Path(observed['stdout']['path']).read_bytes(),
                    'stderr': Path(observed['stderr']['path']).read_bytes()}

        def output(argv):
            value = query(argv)
            if value['exit'] != 0 or value['stderr']:
                raise ValueError(f'Native {argv[0]} did not complete without diagnostics')
            return value['stdout'].decode('utf-8', 'strict').strip()

        def pool_present():
            return pool in output(['/sbin/zpool', 'list', '-H', '-o', 'name']).splitlines()

        def observe(claim, row):
            if fuse:
                return plain_fuse_observation(claim, row, output, filesystem)
            if filesystem == 'ext4':
                return plain_ext4_observation(claim, row, output)
            if filesystem == 'hammer2':
                return plain_hammer2_observation(claim, row, output)
            if filesystem == 'zfs':
                return plain_zfs_observation(claim, row, output)
            return plain_ufs2_observation(claim, row, output, filesystem=filesystem)

        claim_path, opened_path, retired_path = (journal / name for name in ('claim.json', 'mounted.json', 'retired.json'))
        target, image = prefix / 'backing', journal / 'backing.img'
        if action == 'prepare':
            target.mkdir(mode=0o700)
            gid = pwd.getpwuid(owner['uid']).pw_gid
            source = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(source, image_bytes)
                os.fchown(source, owner['uid'], gid)
                os.fsync(source)
                identity = storage_source_record(os.fstat(source))
            finally:
                os.close(source)
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': identity,
                     'source_parent': str(journal), 'mountpoint': str(target), 'underlay': mount_root_metadata(target.lstat()),
                     'gid': gid, 'unit': None}
            if allow_reboot:
                claim['boot'] = boot
            save_record(claim_path, claim)
            original_units = freebsd_md_units(output(['/sbin/mdconfig', '-l']))
            unit = output(['/sbin/mdconfig', '-a', '-t', 'vnode', '-f', str(image), '-S', '512'])
            if len(freebsd_md_units(unit)) != 1 or unit in original_units:
                raise ValueError('The new plain UFS2 backing did not receive a fresh memory disk')
            claim['unit'] = unit
            plain_md(claim, output)
            save_record(claim_path, claim)
            device = '/dev/' + unit
            if fuse:
                formatter, mounter = FREEBSD_FUSE_BACKINGS[filesystem]
                if query([*formatter, device])['exit'] != 0:
                    raise ValueError(f'Format of the plain FreeBSD {filesystem} backing failed')
                plain_md(claim, output)
                options = f"uid={owner['uid']},gid={gid},dmask=0077,fmask=0177"
                if query([mounter, '-o', options, device, str(target)])['exit'] != 0:
                    raise ValueError(f'Mount of the plain FreeBSD {filesystem} backing failed')
            elif filesystem == 'ext4':
                root_path(FREEBSD_EXT4_FORMAT[0])
                if query([*FREEBSD_EXT4_FORMAT, device])['exit'] != 0:
                    raise ValueError('Format of the plain FreeBSD ext4 backing failed')
                plain_md(claim, output)
                output(['/sbin/mount', '-t', 'ext2fs', '-o', 'rw', device, str(target)])
            elif filesystem == 'hammer2':
                output(['/sbin/kldload', '-n', '/boot/modules/hammer2.ko'])
                formatted = output(['/usr/local/sbin/newfs_hammer2', '-L', 'DATA', '-s', '1g', device])
                claim['data'] = plain_hammer2_data(formatted)
                plain_md(claim, output)
                save_record(claim_path, claim)
                output(['/usr/local/sbin/mount_hammer2', '-o', 'rw', device + '@DATA', str(target)])
            elif filesystem == 'zfs':
                if pool_present():
                    raise ValueError('Plain FreeBSD ZFS requires a fresh pool name')
                original = plain_md(claim, output)
                output(['/sbin/zpool', 'create', '-m', 'legacy', '-o', 'cachefile=none', pool, device])
                claim['pool'] = plain_zfs_pool(pool, original, output, mounted=False)
                if plain_md(claim, output) != original:
                    raise ValueError('Plain FreeBSD ZFS vdev changed before mounting')
                save_record(claim_path, claim)
                output(['/sbin/mount', '-t', 'zfs', '-o', 'rw', pool, str(target)])
            else:
                output(['/sbin/newfs', '-O', filesystem[-1], '-b', '32768', '-f', '4096', device])
                plain_md(claim, output)
                output(['/sbin/mount', '-t', 'ufs', device, str(target)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction or claim['image'] != str(image)
                    or claim['source_parent'] != str(journal) or claim['mountpoint'] != str(target)
                    or ('boot' in claim) is not allow_reboot):
                raise ValueError('Plain UFS2 backing differs from its original transaction')
            if action == 'retire' and retired_path.exists():
                receipt = load_json(root_path(retired_path, single=True).read_bytes())
                if (os.path.lexists(image) or os.path.lexists(target)
                        or receipt['transaction'] != transaction or receipt['status'] != 'retired'):
                    raise ValueError('Retired UFS2 backing reappeared')
                guard_owner(owner, **boot_options)
                return receipt
        row = plain_mount_row(claim['mountpoint'], output)
        original = load_json(root_path(opened_path, single=True).read_bytes()) if allow_reboot and opened_path.exists() else None
        if action == 'reopen':
            marker = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from', single=True)
            intent = journal / 'reopen.intent.json'
            unit = claim['unit']
            if (not isinstance(unit, str) or freebsd_md_units(unit) != [unit]
                    or original is None or original['boot'] != marker.read_text().strip() or original['boot'] == boot
                    or os.path.lexists(intent) or row is not None
                    or mount_root_metadata(target.lstat()) != claim['underlay'] or any(target.iterdir())
                    or unit in freebsd_md_units(output(['/sbin/mdconfig', '-l']))):
                raise ValueError('FreeBSD reboot does not identify the original released backing')
            require_released_native_sessions(target)
            previous_release = freebsd_storage_unreferenced(claim, query, image_bytes=image_bytes, **boot_options)
            save_record(intent, {'from': original['boot'], 'boot': boot})
            output(['/sbin/mdconfig', '-a', '-t', 'vnode', '-f', str(image), '-S', '512', '-u', unit])
            device = plain_md(claim, output)
            output(['/sbin/mount', '-t', 'ufs', device['path'], str(target)])
            row = plain_mount_row(claim['mountpoint'], output)
        elif allow_reboot and (original or claim)['boot'] != boot:
            raise ValueError('FreeBSD backing requires its original fixture after reboot')
        if action == 'retire':
            require_released_native_sessions(target)
            if row is not None:
                observed = observe(claim, row)
                if opened_path.exists() and load_json(root_path(opened_path, single=True).read_bytes())['backing'] != observed:
                    raise ValueError('Plain UFS2 backing changed before ordinary unmount')
                output(['/sbin/umount', str(target)])
            if (plain_mount_row(str(target), output) is not None or mount_root_metadata(target.lstat()) != claim['underlay']
                    or any(target.iterdir())):
                raise ValueError('Plain UFS2 backing left a mount or changed its original empty underlay')
            if filesystem == 'zfs' and pool_present():
                original = plain_md(claim, output)
                facts = plain_zfs_pool(pool, original, output, mounted=False)
                if facts != claim.get('pool', facts) or plain_md(claim, output) != original:
                    raise ValueError('FreeBSD ZFS pool differs from the original fixture before export')
                output(['/sbin/zpool', 'export', pool])
                if pool_present():
                    raise ValueError('Plain FreeBSD ZFS pool remains imported')
            if claim['unit'] is not None and claim['unit'] in freebsd_md_units(output(['/sbin/mdconfig', '-l'])):
                plain_md(claim, output)
                output(['/sbin/mdconfig', '-d', '-u', claim['unit']])
            release = freebsd_storage_unreferenced(claim, query, image_bytes=image_bytes, **boot_options)
            image.unlink()
            target.rmdir()
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, receipt)
        else:
            if row is None:
                raise ValueError('Plain UFS2 has no mounted backing')
            backing = observe(claim, row)
            directory = target / 'data'
            if action == 'prepare':
                directory.mkdir(mode=0o700)
                if not fuse:
                    os.chown(directory, owner['uid'], claim['gid'])
            data = mount_root_metadata(directory.lstat())
            if (data['uid'] != owner['uid'] or data['gid'] != claim['gid'] or data['mode'] != 0o40700
                    or data['device'] != backing['root']['device']):
                raise ValueError('Plain UFS2 data directory changed its login or filesystem')
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'ready',
                       'backing': backing, 'directory': {'path': str(directory), **data}}
            if allow_reboot:
                receipt['boot'] = boot
            if action == 'prepare':
                save_record(opened_path, receipt)
            elif action == 'reopen':
                if not same_reopened_ufs2(original, receipt):
                    raise ValueError('FreeBSD remounted a different UFS2 backing')
                save_record(opened_path, receipt)
                receipt |= {'previous_release': previous_release}
            elif receipt != load_json(root_path(opened_path, single=True).read_bytes()):
                raise ValueError('Plain UFS2 backing differs from its original mounted identity')
        guard_owner(owner, **boot_options)
        return receipt
    finally:
        os.close(descriptor)


def administrator_plain_ufs2_source(filesystem='ufs2', *, allow_reboot=False):
    if filesystem not in FREEBSD_PLAIN_BACKINGS:
        raise ValueError('Plain FreeBSD backing requires an admitted filesystem')
    source = 'import os,platform,pwd,re,stat,sys,json,uuid,time\nfrom pathlib import Path\n_probe_children=[]\n'
    source += f'PLAIN_BASE=Path({str(PLAIN_BASE)!r})\nIMAGE_BYTES={IMAGE_BYTES}\n'
    source += f'HAMMER2_IMAGE_BYTES={HAMMER2_IMAGE_BYTES}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
    source += f'FREEBSD_FUSE_BACKINGS={FREEBSD_FUSE_BACKINGS!r}\nFREEBSD_PLAIN_BACKINGS={FREEBSD_PLAIN_BACKINGS!r}\n'
    source += f'FREEBSD_EXT4_FORMAT={FREEBSD_EXT4_FORMAT!r}\nALLOW_REBOOT={allow_reboot!r}\n'
    source += '\n'.join(inspect.getsource(function) for function in (
        unique_object, reject_constant, load_json, bounded_regular_file, root_path, root_directory, save_record, boot_fields,
        boot_matches, confirmed_pkg_handoff, pkg_boot_identity, guard_owner,
        NativeProbeTimeout, native_query, freebsd_fstat_empty, freebsd_geli_image_bytes, freebsd_md_backing, freebsd_md_identity,
        freebsd_md_units, freebsd_storage_unreferenced, freebsd_ufs2_identity, open_mount_directory, storage_source_record,
        mount_root_metadata, mount_unescape, parse_mounts, plain_md, plain_mount_row, require_released_native_sessions,
        decode_exfat_boot_sector, decode_ext4_superblock, decode_ntfs_boot_sector, plain_ufs2_observation,
        read_plain_md_bytes, plain_ext4_observation, plain_hammer2_data, plain_hammer2_observation,
        decode_zfs_pool, plain_zfs_pool, plain_zfs_observation, plain_fuse_observation, same_reopened_ufs2, plain_ufs2_operation))
    source += f'''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('Plain UFS2 request exceeds its size bound')
 print(json.dumps(plain_ufs2_operation(load_json(raw),filesystem={filesystem!r},allow_reboot=ALLOW_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({{'schema':1,'status':'refused','problem':str(error)}}),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('Plain UFS2 administrator program exceeds its byte limit')
    return source
