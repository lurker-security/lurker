"""Own one plain NetBSD filesystem image for an installed directory case."""

import fcntl
import inspect
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess
import tempfile
import time

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.hammer2_data import HAMMER2_UUID, plain_hammer2_data
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.suites.linux.linux_zfs_identity import decode_zfs_pool
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .netbsd_cgd_chain import NETBSD_EXT4_TOOLS, NETBSD_HAMMER2_TOOLS, vnode_backing_identity
from .netbsd_ffs_identity import ffs_superblock_identity
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from .netbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .netbsd_storage import device_units, parse_modules
from .netbsd_storage_fixture import netbsd_fixture_query
from .netbsd_storage_release import netbsd_storage_released
from .netbsd_zfs_backing import (netbsd_zfs_identity, netbsd_zfs_pool, netbsd_zfs_pool_names,
                                 require_netbsd_zfs_export, validate_netbsd_cgd_pool_name)


NETBSD_PLAIN_FFS_BASE = '/srv/build/lurker/protected/lab/netbsd-plain-ffs'
NETBSD_PLAIN_FFS_BYTES = 512 * 1024**2
NETBSD_PLAIN_HAMMER2_BYTES = 1024**3
NETBSD_PLAIN_BACKINGS = ('ufs1', 'ufs2', 'ext4', 'ntfs', 'hammer2', 'zfs')
NETBSD_PLAIN_NTFS = 'puffs|perfuse|fuseblk'
NETBSD_PLAIN_EXT4_FORMAT = (NETBSD_EXT4_TOOLS[0], '-t', 'ext4', '-F', '-b', '4096', '-O', '^64bit,^metadata_csum,^orphan_file')
NETBSD_PLAIN_EXT4_MOUNT = NETBSD_EXT4_TOOLS[1]
NETBSD_PLAIN_ZFS_TOOLS = ('/sbin/zpool', '/sbin/zfs', '/sbin/mount_zfs')


def plain_ffs_vnode_idle(unit, output):
    if (re.fullmatch(r'vnd(?:0|[1-9][0-9]{0,4})', unit) is None or not output.startswith(unit + ': ')
            or output.count('\n') != 1 or not output.endswith('\n')):
        raise ValueError('NetBSD vnode listing does not identify the requested unit')
    return output == unit + ': not in use\n'


def plain_ffs_mount(claim, output):
    target = claim['mountpoint']
    device = '/dev/' + claim['unit'] + 'd'
    filesystem = claim.get('filesystem', 'ufs2')
    ext4 = filesystem == 'ext4'
    hammer2 = filesystem == 'hammer2'
    source = {'ext4': '/dev/puffs', 'hammer2': device + '@DATA'}.get(filesystem, device)
    native_type = {'ntfs': NETBSD_PLAIN_NTFS, 'ext4': 'puffs|' + device, 'hammer2': 'hammer2',
                   'zfs': 'zfs'}.get(filesystem, 'ffs')
    if filesystem == 'zfs':
        source = 'lurker_qa_' + claim['transaction']
    rows = parse_native_mounts(output, 'NetBSD')
    selected = [row for row in rows if row['target'] == target or row['source'] == device
                or filesystem == 'zfs' and row['source'] == source
                or ext4 and row['type'] == native_type or hammer2 and row['source'].startswith(device + '@')]
    if any(row['target'].startswith(target + '/') for row in rows):
        raise ValueError('NetBSD plain FFS fixture has an unexpected nested mount')
    if not selected:
        return None
    if (len(selected) != 1 or selected[0]['target'] != target or selected[0]['source'] != source
            or selected[0]['type'] != native_type or 'read-only' in selected[0]['flags']
            or claim.get('filesystem') == 'ufs1' and 'log' not in selected[0]['flags']):
        raise ValueError('NetBSD plain mount differs from the assigned writable vnode')
    return selected[0]


def plain_ffs_vnode(claim):
    record = storage_source_record(Path(claim['image']).lstat())
    if record != claim['source']:
        raise ValueError('NetBSD plain FFS image differs from its original file')
    vnode = vnode_backing_identity(claim['unit'])
    if (vnode['source_device'], vnode['source_inode']) != (record['device'], record['inode']):
        raise ValueError('NetBSD plain FFS vnode belongs to a different image')
    return vnode


def plain_ffs_observation(claim, mount, output):
    if mount is None:
        raise ValueError('NetBSD plain FFS fixture has no mounted backing')
    vnode = plain_ffs_vnode(claim)
    raw = '/dev/r' + claim['unit'] + 'd'
    block, raw_node = (Path(path).lstat() for path in (mount['source'], raw))
    root = mount_root_metadata(Path(claim['mountpoint']).lstat())
    if (not stat.S_ISBLK(block.st_mode) or not stat.S_ISCHR(raw_node.st_mode)
            or block.st_uid != 0 or raw_node.st_uid != 0 or os.minor(block.st_rdev) != os.minor(raw_node.st_rdev)
            or root['device'] != block.st_rdev or root['uid'] != 0 or not stat.S_ISDIR(root['mode'])):
        raise ValueError('NetBSD plain FFS root and vnode device do not identify the same backing')
    superblock = ffs_superblock_identity(output(['/usr/sbin/dumpfs', '-s', raw]), raw, provider='vnd',
                                         filesystem=claim.get('filesystem', 'ufs2'))
    if plain_ffs_vnode(claim) != vnode or plain_ffs_mount(claim, output(['/sbin/mount'])) != mount:
        raise ValueError('NetBSD plain FFS changed during native observation')
    return {'vnode': vnode, 'mount': mount, 'root': root, 'superblock': superblock}


def plain_fuse_observation(claim, mount, output):
    vnode = plain_ffs_vnode(claim)
    raw = '/dev/r' + claim['unit'] + 'd'
    block = Path('/dev/' + claim['unit'] + 'd').lstat()
    ntfs = claim['filesystem'] == 'ntfs'
    if (mount is None or not stat.S_ISBLK(block.st_mode) or block.st_uid != 0 or block.st_mode & 0o022
            or ntfs and output(['/usr/sbin/fstyp', '-u', raw]) != 'ntfs\n'):
        raise ValueError('NetBSD plain FUSE backing lacks its mounted vnode or native filesystem')
    target = claim['mountpoint']
    descriptor = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(descriptor))
        if ntfs and (root['uid'], root['gid'], root['mode']) != (claim['lock']['uid'], claim['gid'], 0o40700):
            raise ValueError('NetBSD plain NTFS requires its private login root')
        if not ntfs and (root['uid'], root['mode']) != (0, 0o40755):
            raise ValueError('NetBSD plain ext4 requires its original native root')
        raw_fd = os.open(raw, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            held = os.fstat(raw_fd)
            if (not stat.S_ISCHR(held.st_mode) or held.st_uid != 0 or held.st_mode & 0o022
                    or os.minor(held.st_rdev) != os.minor(block.st_rdev)
                    or not os.path.samestat(held, Path(raw).lstat())):
                raise ValueError('NetBSD plain FUSE backing requires its original raw vnode')
            extent = claim['source']['bytes']
            if ntfs:
                superblock = decode_ntfs_boot_sector(os.pread(raw_fd, 512, 0), extent)
                if superblock['sector_bytes'] != 512:
                    raise ValueError('NetBSD plain NTFS sector size differs from the original vnode')
            else:
                data = os.pread(raw_fd, 1024, 1024)
                superblock = decode_ext4_superblock(data, extent)
                if not data[0x60] & 0x40 or (superblock['block_bytes'], superblock['filesystem_bytes'],
                                            superblock['has_journal']) != (4096, extent, True):
                    raise ValueError('NetBSD plain ext4 has a different volume geometry or journal profile')
        finally:
            os.close(raw_fd)
        if (root != mount_root_metadata(Path(target).lstat())
                or plain_ffs_vnode(claim) != vnode or plain_ffs_mount(claim, output(['/sbin/mount'])) != mount):
            raise ValueError('NetBSD plain FUSE backing changed during observation')
        return {'vnode': vnode, 'mount': mount, 'root': root, 'superblock': superblock}
    finally:
        os.close(descriptor)


def plain_native_observation(claim, mount, output):
    if mount is None:
        raise ValueError('NetBSD fixture has no mounted native backing')
    vnode = plain_ffs_vnode(claim)
    target = claim['mountpoint']
    descriptor = open_mount_directory(target)
    try:
        root = mount_root_metadata(os.fstat(descriptor))
        if claim['filesystem'] == 'zfs':
            facts = netbsd_zfs_pool(claim, output, mounted=True)
        else:
            tool = [NETBSD_HAMMER2_TOOLS[2], '-s', target]
            facts = {'filesystem': 'hammer2', 'pfs_fsid': output([*tool, 'pfs-fsid', 'DATA']).strip(),
                     'cluster_uuid': output([*tool, 'pfs-clid', 'DATA']).strip()}
        if facts != claim['data'] or (root['uid'], root['mode']) != (0, 0o40755):
            raise ValueError('NetBSD native backing differs from its original formatted identity')
        if (root != mount_root_metadata(Path(target).lstat())
                or plain_ffs_vnode(claim) != vnode or plain_ffs_mount(claim, output(['/sbin/mount'])) != mount):
            raise ValueError('NetBSD native backing changed during observation')
        return {'vnode': vnode, 'mount': mount, 'root': root, 'superblock': facts}
    finally:
        os.close(descriptor)


def plain_module_ready(filesystem, listing):
    return any(row['name'] == filesystem and row['class'] == 'vfs' for row in parse_modules(listing))


def netbsd_plain_ffs_operation(request, *, filesystem='ufs2', allow_reboot=False):
    actions = {'prepare', 'observe', 'retire'}
    if filesystem in {'hammer2', 'zfs'}:
        actions.add('enable-module')
    if allow_reboot:
        if filesystem != 'ufs2':
            raise ValueError('NetBSD directory reboot requires its FFSv2 backing')
        actions.add('reopen')
    if (filesystem not in NETBSD_PLAIN_BACKINGS or platform.system() != 'NetBSD' or platform.machine() not in {'amd64', 'x86_64'}
            or not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('NetBSD plain backing requires its fixed native fixture action')
    owner = guard_owner(request['lock'], allow_confirmed_reboot=allow_reboot)
    boot = boot_identity() if allow_reboot else None
    action, transaction = request['action'], request['transaction']
    ntfs = filesystem == 'ntfs'
    fuse = filesystem in {'ext4', 'ntfs'}
    hammer2 = filesystem == 'hammer2'
    zfs = filesystem == 'zfs'
    pool = 'lurker_qa_' + transaction
    image_bytes = NETBSD_PLAIN_HAMMER2_BYTES if hammer2 else NETBSD_PLAIN_FFS_BYTES
    base = Path(NETBSD_PLAIN_FFS_BASE)
    prefix = (base if filesystem in {'ufs1', 'ufs2'} else base.with_name('netbsd-plain-' + filesystem)) / transaction
    if action == 'enable-module':
        parent = root_directory(prefix.parent, 0o755)
        journal = parent / ('module-' + transaction)
        journal.mkdir(mode=0o700)

        def loaded(label):
            result = netbsd_fixture_query(journal, label, [str(root_path('/sbin/modstat'))])
            if result['exit'] != 0 or result['stderr']:
                raise ValueError('NetBSD module inventory is unavailable')
            return plain_module_ready(filesystem, result['stdout'])

        present = ready = loaded('before')
        if not present:
            guard_owner(owner)
            module = filesystem
            if hammer2:
                release = platform.release()
                if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', release):
                    raise ValueError('The NetBSD kernel release is invalid')
                try:
                    module = str(root_path(f'/usr/pkg/lib/modules/amd64/{release}/hammer2.kmod'))
                except FileNotFoundError:
                    module = None
            if module is not None:
                result = netbsd_fixture_query(journal, 'load', [str(root_path('/sbin/modload')), module])
                ready = loaded('after') and result['exit'] == 0 and not result['stderr']
        guard_owner(owner)
        return {'schema': 1, 'transaction': transaction, 'filesystem': filesystem,
                'initially_loaded': present, 'status': 'ready' if ready else 'blocked'}
    if action == 'prepare':
        if ntfs:
            tool = str(root_path('/sbin/sysctl'))
            socket = subprocess.run([tool, '-n', 'kern.sbmax'], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
            if (socket.returncode != 0 or socket.stderr or re.fullmatch(rb'[0-9]{1,18}\n', socket.stdout) is None
                    or int(socket.stdout) < 4194304):
                raise ValueError('NetBSD plain NTFS requires the host socket buffer limit')
        space = os.statvfs(prefix.parent.parent)
        free = space.f_bavail * space.f_frsize
        if free < image_bytes:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(prefix.parent.parent),
                    'required_bytes': image_bytes, 'available_bytes': free}
        root_directory(prefix.parent, 0o755)
        # The login opens each parent directory when it verifies the native mount.
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    image, backing = journal / 'plain.img', prefix / 'backing'
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / 'guard', single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        operation = Path(tempfile.mkdtemp(prefix=action + '-', dir=journal))
        sequence = 0

        def query(argv):
            nonlocal sequence
            sequence += 1
            return netbsd_fixture_query(operation, f'native-{sequence}', argv)

        def output(argv):
            root_path(argv[0])
            result = query(argv)
            if result['exit'] != 0 or result['stderr']:
                raise ValueError(f'NetBSD native command refused its plain FFS fixture action: {argv[0]}')
            return result['stdout']

        def idle(unit):
            return plain_ffs_vnode_idle(unit, output(['/usr/sbin/vndconfig', '-l', unit]))

        observe = {'ext4': plain_fuse_observation, 'ntfs': plain_fuse_observation,
                   'hammer2': plain_native_observation, 'zfs': plain_native_observation}.get(filesystem, plain_ffs_observation)
        claim_path, mounted_path, retired_path = (journal / name for name in ('claim.json', 'mounted.json', 'retired.json'))
        if action == 'prepare':
            unit = next((name for name in device_units('vnd') if idle(name)), None)
            if unit is None:
                raise ValueError('NetBSD has no available native vnode unit')
            if (hammer2 or zfs) and not plain_module_ready(filesystem, output(['/sbin/modstat'])):
                raise ValueError('NetBSD backing module disappeared after the initial inventory')
            if zfs and pool in netbsd_zfs_pool_names(output):
                raise ValueError('NetBSD ZFS pool already exists before fixture creation')
            backing.mkdir(mode=0o700)
            file = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(file, image_bytes)
                os.fsync(file)
                source = storage_source_record(os.fstat(file))
            finally:
                os.close(file)
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': source,
                     'source_parent': str(journal), 'mountpoint': str(backing), 'underlay': mount_root_metadata(backing.lstat()),
                     'gid': pwd.getpwuid(owner['uid']).pw_gid, 'unit': unit}
            if filesystem != 'ufs2':
                claim['filesystem'] = filesystem
            if allow_reboot:
                claim['reboot'] = True
            save_record(claim_path, claim)
            if ntfs:
                tool = str(root_path('/usr/pkg/sbin/mkntfs'))
                if query([tool, '-F', '-Q', str(image)])['exit'] != 0:
                    raise ValueError('NetBSD plain NTFS format failed')
            elif filesystem == 'ext4':
                root_path(NETBSD_PLAIN_EXT4_FORMAT[0])
                if query([*NETBSD_PLAIN_EXT4_FORMAT, str(image)])['exit'] != 0:
                    raise ValueError('NetBSD plain ext4 format failed')
            elif not (hammer2 or zfs):
                output(['/sbin/newfs', '-F', '-O', filesystem[-1], '-S', '512', '-s', str(image_bytes // 512),
                        '-b', '32768', '-f', '4096', str(image)])
            if storage_source_record(image.lstat()) != source or not idle(unit):
                raise ValueError('NetBSD image or unallocated vnode changed before attach')
            output(['/usr/sbin/vndconfig', '-c', unit, str(image)])
            vnode = plain_ffs_vnode(claim)
            device = '/dev/' + unit + 'd'
            if fuse:
                if ntfs:
                    tool = str(root_path('/usr/pkg/bin/ntfs-3g'))
                    options = f"rw,uid={owner['uid']},gid={claim['gid']},umask=077"
                else:
                    tool = str(root_path(NETBSD_PLAIN_EXT4_MOUNT))
                    options = 'rw+,default_permissions'
                argv = [tool, '-o', options, device, str(backing)]
                if ntfs:
                    providers = root_path('/usr/pkg/libexec/lurker/netbsd', True)
                    for name in ('libpuffs.so.2', 'libperfuse.so.0', 'perfused'):
                        root_path(providers / name)
                    argv = [str(root_path('/usr/bin/env')), 'LD_LIBRARY_PATH=' + str(providers), *argv]
                if query(argv)['exit'] != 0:
                    raise ValueError(f'NetBSD plain {filesystem} mount failed')
                deadline = time.monotonic() + 5
                while plain_ffs_mount(claim, output(['/sbin/mount'])) is None and time.monotonic() < deadline:
                    time.sleep(0.1)
            elif hammer2:
                formatter, mounter, _ = NETBSD_HAMMER2_TOOLS
                claim['data'] = plain_hammer2_data(output([formatter, '-L', 'DATA', '-s', '1g', device]))
                if plain_ffs_vnode(claim) != vnode:
                    raise ValueError('NetBSD HAMMER2 vnode changed during format')
                save_record(claim_path, claim)
                output([mounter, '-o', 'rw', device + '@DATA', str(backing)])
            elif zfs:
                output(['/sbin/zpool', 'create', '-m', 'legacy', '-o', 'cachefile=none', pool, device])
                claim['data'] = netbsd_zfs_pool(claim, output, mounted=False)
                if plain_ffs_vnode(claim) != vnode:
                    raise ValueError('NetBSD ZFS vnode changed during pool creation')
                save_record(claim_path, claim)
                output(['/sbin/mount', '-t', 'zfs', '-o', 'rw', pool, str(backing)])
            else:
                options = ['-o', 'log'] if filesystem == 'ufs1' else []
                output(['/sbin/mount', '-t', 'ffs', *options, device, str(backing)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction or claim['image'] != str(image)
                    or claim['source_parent'] != str(journal) or claim['mountpoint'] != str(backing)
                    or claim.get('filesystem', 'ufs2') != filesystem
                    or claim.get('reboot', False) is not allow_reboot
                    or re.fullmatch(r'vnd(?:0|[1-9][0-9]{0,4})', claim['unit']) is None):
                raise ValueError('NetBSD plain FFS differs from its original transaction')
            if retired_path.exists():
                raise ValueError('NetBSD plain FFS transaction is already retired')
        previous = None
        release = None
        if allow_reboot and action != 'prepare':
            previous = load_json(root_path(mounted_path, single=True).read_bytes())
            if action == 'reopen':
                marker = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from', single=True)
                unit = claim['unit']
                if (previous['boot'] == boot or previous['boot'] != marker.read_text().strip()
                        or plain_ffs_mount(claim, output(['/sbin/mount'])) is not None
                        or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir())
                        or storage_source_record(image.lstat()) != claim['source'] or not idle(unit)):
                    raise ValueError('NetBSD reboot does not identify the original released backing')
                release = netbsd_storage_released(claim, None, query)
                output(['/usr/sbin/vndconfig', '-c', unit, str(image)])
                plain_ffs_vnode(claim)
                output(['/sbin/mount', '-t', 'ffs', '/dev/' + unit + 'd', str(backing)])
            elif previous['boot'] != boot:
                raise ValueError('NetBSD plain FFS requires its original backing after reboot')
        observed = plain_ffs_mount(claim, output(['/sbin/mount']))
        directory = backing / 'data'
        if action == 'retire':
            if observed is not None:
                current = observe(claim, observed, output)
                if mounted_path.exists() and load_json(root_path(mounted_path, single=True).read_bytes())['backing'] != current:
                    raise ValueError('NetBSD plain FFS native backing changed before close')
                output(['/sbin/umount', str(backing)])
            if (plain_ffs_mount(claim, output(['/sbin/mount'])) is not None
                    or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir())):
                raise ValueError('NetBSD plain FFS mountpoint did not return to its original underlay')
            unit = claim['unit']
            if zfs and pool in netbsd_zfs_pool_names(output):
                vnode = plain_ffs_vnode(claim)
                facts = netbsd_zfs_pool(claim, output, mounted=False)
                if ('data' in claim and facts != claim['data']) or plain_ffs_vnode(claim) != vnode:
                    raise ValueError('NetBSD ZFS pool changed before export')
                output(['/sbin/zpool', 'export', pool])
                if pool in netbsd_zfs_pool_names(output):
                    raise ValueError('NetBSD ZFS pool remains active after export')
            if not idle(unit):
                plain_ffs_vnode(claim)
                output(['/usr/sbin/vndconfig', '-u', unit])
            if not idle(unit) or storage_source_record(image.lstat()) != claim['source']:
                raise ValueError('NetBSD plain FFS vnode has not released its original image')
            release = netbsd_storage_released(claim, None, query)
            image.unlink()
            backing.rmdir()
            result = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, result)
        else:
            current = observe(claim, observed, output)
            if action == 'prepare':
                directory.mkdir(mode=0o700)
                if not ntfs:
                    os.chown(directory, owner['uid'], claim['gid'])
                    directory.chmod(0o700)
            data = mount_root_metadata(directory.lstat())
            if ((data['uid'], data['gid'], data['mode']) != (owner['uid'], claim['gid'], 0o40700)
                    or data['device'] != current['root']['device']):
                raise ValueError('NetBSD plain FFS data directory has a different owner or filesystem')
            result = {'schema': 1, 'transaction': transaction, 'status': 'ready',
                      'backing': current, 'directory': {'path': str(directory), **data}}
            if allow_reboot:
                result['boot'] = boot
            if action == 'prepare':
                save_record(mounted_path, result)
            elif action == 'reopen':
                if result != previous | {'boot': boot}:
                    raise ValueError('NetBSD remounted a different FFSv2 backing')
                save_record(mounted_path, result)
                result = result | {'previous_release': release}
            elif result != load_json(root_path(mounted_path, single=True).read_bytes()):
                raise ValueError('NetBSD plain FFS differs from its original mounted identity')
        guard_owner(owner, allow_confirmed_reboot=allow_reboot)
        return result
    finally:
        os.close(descriptor)


def administrator_netbsd_plain_ffs_source(filesystem='ufs2', *, allow_reboot=False):
    if filesystem not in NETBSD_PLAIN_BACKINGS:
        raise ValueError('Plain NetBSD backing requires an assigned native filesystem')
    source = ('import fcntl,json,os,platform,pwd,re,stat,struct,subprocess,sys,tempfile,time\n'
              'from pathlib import Path\n_probe_children=[]\n')
    source += f'NETBSD_PLAIN_FFS_BASE={NETBSD_PLAIN_FFS_BASE!r}\nNETBSD_PLAIN_FFS_BYTES={NETBSD_PLAIN_FFS_BYTES}\n'
    source += f'NETBSD_PLAIN_BACKINGS={NETBSD_PLAIN_BACKINGS!r}\nNETBSD_PLAIN_NTFS={NETBSD_PLAIN_NTFS!r}\n'
    source += f'NETBSD_PLAIN_EXT4_FORMAT={NETBSD_PLAIN_EXT4_FORMAT!r}\nNETBSD_PLAIN_EXT4_MOUNT={NETBSD_PLAIN_EXT4_MOUNT!r}\n'
    source += f'NETBSD_PLAIN_HAMMER2_BYTES={NETBSD_PLAIN_HAMMER2_BYTES}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
    source += f'NETBSD_HAMMER2_TOOLS={NETBSD_HAMMER2_TOOLS!r}\n'
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_identity,
                 confirmed_bsd_handoff, guard_owner,
                 save_record, NativeProbeTimeout, native_query, netbsd_fixture_query, bsd_active_references,
                 parse_native_mounts, storage_source_record, mount_root_metadata, open_mount_directory, vnode_backing_identity, device_units,
                 ffs_superblock_identity, validate_netbsd_cgd_pool_name, require_netbsd_zfs_export,
                 netbsd_storage_released, plain_ffs_vnode_idle, plain_ffs_mount,
                 plain_ffs_vnode, plain_ffs_observation, decode_ext4_superblock, decode_ntfs_boot_sector,
                 plain_fuse_observation, plain_hammer2_data, decode_zfs_pool, netbsd_zfs_identity, netbsd_zfs_pool,
                 netbsd_zfs_pool_names, plain_native_observation, parse_modules, plain_module_ready,
                 netbsd_plain_ffs_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('NetBSD plain FFS request exceeds its bound')
 print(json.dumps(netbsd_plain_ffs_operation(load_json(raw),filesystem={filesystem!r},allow_reboot={allow_reboot!r}),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({{'schema':1,'status':'refused','problem':str(error)}},sort_keys=True),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    return source
