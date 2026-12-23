"""Own the plain OpenBSD backing image used by the directory suite."""

import inspect

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, VNDIOCGET, ffs1_identity, ffs2_identity, node_identity,
                                     raw_ffs1_identity, raw_ffs2_identity, raw_node, vnode_backing_identity)
from .openbsd_crypto_release import openbsd_crypto_released
from .openbsd_exchange_filesystem import OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_writer
from lurker_lab.common.openbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_storage import parse_disks, vnode_nodes
from .openbsd_storage_fixture import openbsd_fixture_queries


OPENBSD_PLAIN_FFS_BASE = '/srv/build/lurker/protected/lab/obsd-ffs'
OPENBSD_PLAIN_BACKINGS = ('ufs1', 'ufs2', 'ntfs')
OPENBSD_NTFS_FORMAT, OPENBSD_NTFS_MOUNT = OPENBSD_EXCHANGE_TOOLS['ntfs']
PLAIN_FFS_BYTES = 64 * 1024**2
PLAIN_FFS_SECTORS = PLAIN_FFS_BYTES // 512
PLAIN_FFS_OFFSET = 64


def openbsd_plain_ffs_label(unit, output, *, partitioned):
    import re
    if not output.startswith(f'# /dev/r{unit}c:\n') or len(re.findall(r'^bytes/sector: 512$', output, re.M)) != 1:
        raise ValueError('OpenBSD vnode label differs from the assigned 512-byte device')
    rows = re.findall(r'^  ([a-p]):[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+(\S+)', output, re.M)
    whole = ('c', str(PLAIN_FFS_SECTORS), '0', 'unused')
    partition = ('a', str(PLAIN_FFS_SECTORS - PLAIN_FFS_OFFSET), str(PLAIN_FFS_OFFSET), '4.2BSD')
    if rows != ([partition, whole] if partitioned else [whole]):
        raise ValueError('OpenBSD vnode label differs from its exact fixture partition layout')
    return output


def openbsd_plain_ntfs_daemon(block, mountpoint, options, native):
    return openbsd_exchange_writer(OPENBSD_NTFS_MOUNT, block, mountpoint, options, native)


def openbsd_plain_ffs_operation(request, *, filesystem='ufs2', allow_reboot=False):
    import fcntl
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    import stat
    import tempfile

    actions = {'prepare', 'observe', 'retire'}
    if allow_reboot:
        actions.add('reopen')
    if (filesystem not in OPENBSD_PLAIN_BACKINGS or (allow_reboot and filesystem != 'ufs2')
            or platform.system() != 'OpenBSD' or platform.machine() != 'amd64'
            or not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('OpenBSD plain FFS requires its fixed native fixture action')
    guard_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **guard_options)
    boot = boot_identity() if allow_reboot else None
    action, transaction = request['action'], request['transaction']
    prefix = Path(OPENBSD_PLAIN_FFS_BASE) / transaction
    ntfs = filesystem == 'ntfs'
    expected_type = 'fuse' if ntfs else 'ffs'
    gid = pwd.getpwuid(owner['uid']).pw_gid
    options = f"rw,uid={owner['uid']},gid={gid},umask=077"
    if action == 'prepare':
        space = os.statvfs(prefix.parent.parent)
        free = space.f_bavail * space.f_frsize
        if free < PLAIN_FFS_BYTES:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(prefix.parent.parent),
                    'required_bytes': PLAIN_FFS_BYTES, 'available_bytes': free}
        root_directory(prefix.parent, 0o755)
        # The login's descriptor observer opens every ancestor read-only.
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    image, backing, payload = journal / 'plain.img', prefix / 'backing', prefix / 'payload'
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / 'guard', single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        query = openbsd_fixture_queries(Path(tempfile.mkdtemp(prefix=action + '-', dir=journal)))

        def native(argv):
            root_path(argv[0])
            result = query(argv)
            warning = (argv[0] == '/sbin/newfs' and re.fullmatch(
                r'newfs: reduced number of fragments per cylinder group from [0-9]+ to [0-9]+ to enlarge last cylinder group\n',
                result['stderr']) is not None)
            if result['exit'] != 0 or (result['stderr'] and not warning):
                raise ValueError(f'OpenBSD native command refused its plain FFS fixture action: {argv[0]}')
            return result['stdout']

        def idle(unit):
            row = native(['/sbin/vnconfig', '-l', unit])
            if not row.startswith(unit + ': ') or row.count('\n') != 1 or not row.endswith('\n'):
                raise ValueError('OpenBSD vnode status differs from the assigned unit')
            return row == unit + ': not in use\n'

        def binding():
            source = storage_source_record(image.lstat())
            if source != claim['source']:
                raise ValueError('OpenBSD plain FFS image differs from its original file')
            current = vnode_backing_identity(unit)
            if (current['source_device'], current['source_inode']) != (source['device'], source['inode']):
                raise ValueError('OpenBSD vnode refers to a different image')
            return current

        def mounts():
            rows = parse_native_mounts(native(['/sbin/mount']), 'OpenBSD')
            allowed = {str(payload / 'mount')} if action == 'observe' else set()
            if any(row['target'] not in allowed and
                   (row['target'].startswith((str(backing) + '/', str(payload) + '/')) or row['target'] == str(payload))
                   for row in rows):
                raise ValueError('OpenBSD preferences fixture has an unexpected nested mount')
            selected = [row for row in rows if row['target'] == str(backing) or row['source'] == block]
            if not selected:
                return None
            if (len(selected) != 1 or selected[0]['target'] != str(backing)
                    or selected[0]['source'] != ('fusefs' if ntfs else block)
                    or selected[0]['type'] != expected_type or 'read-only' in selected[0]['flags']):
                raise ValueError('OpenBSD backing mount differs from the assigned writable vnode')
            return selected[0]

        def observe(mounted):
            if mounted is None:
                raise ValueError('OpenBSD plain FFS fixture has no mounted backing')
            vnode = binding()
            current = observe_openbsd_mount({'schema': 1, 'lock': owner, 'path': str(backing)}, **guard_options)
            info = Path(block).lstat()
            if (not stat.S_ISBLK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or current['source'] != mounted['source'] or current['filesystem'] != expected_type
                    or current['readonly']):
                raise ValueError('OpenBSD backing root differs from its writable native mount')
            evidence = {}
            if ntfs:
                root = current['root']
                if (root['uid'], root['gid'], root['mode']) != (owner['uid'], gid, 0o40700):
                    raise ValueError('OpenBSD NTFS root is not private to the assigned login')
                writer = openbsd_plain_ntfs_daemon(block, str(backing), options, native)
                with raw_node('r' + unit + 'c') as (descriptor, raw):
                    if os.minor(raw.st_rdev) != os.minor(info.st_rdev):
                        raise ValueError('OpenBSD NTFS raw node differs from the mounted writer device')
                    superblock = decode_ntfs_boot_sector(os.pread(descriptor, 512, 0), PLAIN_FFS_BYTES)
                if superblock['sector_bytes'] != 512 or writer != openbsd_plain_ntfs_daemon(block, str(backing), options, native):
                    raise ValueError('OpenBSD NTFS geometry or writer changed during observation')
                evidence['writer_pid'] = writer
            else:
                if current['root']['device'] != info.st_rdev or current['root']['uid'] != 0:
                    raise ValueError('OpenBSD plain FFS root differs from its writable native device')
                read_superblock = raw_ffs1_identity if filesystem == 'ufs1' else raw_ffs2_identity
                superblock = read_superblock(unit, info.st_rdev, provider='vnd')
                if superblock['filesystem_bytes'] > (PLAIN_FFS_SECTORS - PLAIN_FFS_OFFSET) * 512:
                    raise ValueError('OpenBSD FFS exceeds its assigned vnode partition')
            if binding() != vnode or mounts() != mounted:
                raise ValueError('OpenBSD backing identity changed during observation')
            return {'vnode': vnode, 'mount': current, 'superblock': superblock, **evidence}

        claim_path, ready_path, retired_path = (journal / name for name in ('claim.json', 'ready.json', 'retired.json'))
        if action == 'prepare':
            unit = next((name for name in vnode_nodes()[0] if idle(name)), None)
            if unit is None:
                raise ValueError('OpenBSD has no available vnode unit')
            backing.mkdir(mode=0o700)
            file = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(file, PLAIN_FFS_BYTES)
                os.fsync(file)
                source = storage_source_record(os.fstat(file))
            finally:
                os.close(file)
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': source, 'unit': unit,
                     'source_parent': str(journal), 'mountpoint': str(backing), 'underlay': mount_root_metadata(backing.lstat())}
            if filesystem != 'ufs2':
                claim['filesystem'] = filesystem
            if allow_reboot:
                claim['boot'] = boot
            save_record(claim_path, claim)
            if ntfs:
                # The raw character device rejects the formatter's unaligned writes.
                root_path(OPENBSD_NTFS_FORMAT)
                if query([OPENBSD_NTFS_FORMAT, '-F', '-Q', '-s', '512', str(image)])['exit'] != 0:
                    raise ValueError('Format of the plain OpenBSD NTFS image failed')
            if storage_source_record(image.lstat()) != source or not idle(unit):
                raise ValueError('OpenBSD image or free vnode changed before attach')
            native(['/sbin/vnconfig', unit, str(image)])
            binding()
            if ntfs:
                block = '/dev/' + unit + 'c'
                native([OPENBSD_NTFS_MOUNT, '-o', options, block, str(backing)])
            else:
                label = openbsd_plain_ffs_label(unit, native(['/sbin/disklabel', unit]), partitioned=False)
                label_path = journal / 'disklabel'
                with label_path.open('x') as stream:
                    stream.write(label + f'  a: {PLAIN_FFS_SECTORS - PLAIN_FFS_OFFSET} {PLAIN_FFS_OFFSET} 4.2BSD 2048 16384 1\n')
                binding()
                native(['/sbin/disklabel', '-R', unit, str(label_path)])
                openbsd_plain_ffs_label(unit, native(['/sbin/disklabel', unit]), partitioned=True)
                binding()
                with raw_node('r' + unit + 'a'):
                    version = '1' if filesystem == 'ufs1' else '2'
                    native(['/sbin/newfs', '-O', version, '-S', '512', '-b', '16384', '-f', '2048', '/dev/r' + unit + 'a'])
                binding()
                block = '/dev/' + unit + 'a'
                native(['/sbin/mount', '-t', 'ffs', block, str(backing)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            unit = claim['unit']
            if (claim['lock'] != owner or claim['transaction'] != transaction or claim['image'] != str(image)
                    or claim['source_parent'] != str(journal) or claim['mountpoint'] != str(backing)
                    or claim.get('filesystem', 'ufs2') != filesystem
                    or ('boot' in claim) != allow_reboot
                    or re.fullmatch(r'vnd(?:0|[1-9][0-9]{0,4})', unit) is None or retired_path.exists()):
                raise ValueError('OpenBSD fixture differs from its original vnode transaction')
            block = '/dev/' + unit + ('c' if ntfs else 'a')
        mounted = mounts()
        previous = load_json(root_path(ready_path, single=True).read_bytes()) if ready_path.exists() else None
        if action == 'reopen':
            marker = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from', single=True)
            intent = journal / 'reopen.intent.json'
            if (previous is None or previous['boot'] != claim['boot'] or previous['boot'] == boot
                    or previous['boot'] != marker.read_text().strip() or os.path.lexists(intent)
                    or mounted is not None or mount_root_metadata(backing.lstat()) != claim['underlay']
                    or any(backing.iterdir()) or storage_source_record(image.lstat()) != claim['source']
                    or not idle(unit)):
                raise ValueError('OpenBSD reboot does not identify the original released FFSv2 backing')
            previous_release = openbsd_crypto_released(claim, None, query, additional_paths=(str(payload),))
            save_record(intent, {'from': previous['boot'], 'boot': boot})
            native(['/sbin/vnconfig', unit, str(image)])
            binding()
            openbsd_plain_ffs_label(unit, native(['/sbin/disklabel', unit]), partitioned=True)
            if raw_ffs2_identity(unit, Path(block).lstat().st_rdev, provider='vnd') != previous['backing']['superblock']:
                raise ValueError('OpenBSD vnode does not contain the original FFSv2 filesystem')
            native(['/sbin/mount', '-t', 'ffs', block, str(backing)])
            mounted = mounts()
        elif allow_reboot and (previous or claim)['boot'] != boot:
            raise ValueError('OpenBSD plain FFS requires its original backing after reboot')
        if action == 'retire':
            payload_exists = os.path.lexists(payload)
            if payload_exists:
                plain = mount_root_metadata(payload.lstat())
                if (previous is None or previous['payload'] != {'path': str(payload), **plain}
                        or set(child.name for child in payload.iterdir()) - {'mount'}):
                    raise ValueError('OpenBSD private plaintext mount parent changed before retirement')
            if mounted is not None:
                current = observe(mounted)
                if previous is not None and previous['backing'] != current:
                    raise ValueError('OpenBSD native backing changed before close')
                native(['/sbin/umount', str(backing)])
            if mounts() is not None or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir()):
                raise ValueError('OpenBSD fixture did not return to its original underlay')
            if not idle(unit):
                binding()
                native(['/sbin/vnconfig', '-u', unit])
            if not idle(unit) or storage_source_record(image.lstat()) != claim['source']:
                raise ValueError('OpenBSD vnode did not release its original image')
            release = openbsd_crypto_released(claim, None, query, additional_paths=(str(payload),))
            if payload_exists:
                point = payload / 'mount'
                if os.path.lexists(point):
                    point.rmdir()
                payload.rmdir()
            image.unlink()
            backing.rmdir()
            result = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, result)
        else:
            current = observe(mounted)
            directory = backing / 'data'
            if action == 'prepare':
                for path in (directory, payload):
                    path.mkdir(mode=0o700)
                    if path == payload or not ntfs:
                        os.chown(path, owner['uid'], gid)
                        path.chmod(0o700)
            data, plain = (mount_root_metadata(path.lstat()) for path in (directory, payload))
            if (any((info['uid'], info['gid'], info['mode']) != (owner['uid'], gid, 0o40700) for info in (data, plain))
                    or data['device'] != current['mount']['root']['device']):
                raise ValueError('OpenBSD preferences paths have a different login owner or backing')
            result = {'schema': 1, 'transaction': transaction, 'status': 'ready', 'backing': current,
                      'directory': {'path': str(directory), **data}, 'payload': {'path': str(payload), **plain}}
            if allow_reboot:
                result['boot'] = boot
            if action == 'prepare':
                save_record(ready_path, result)
            elif action == 'reopen':
                if previous | {'boot': boot} != result:
                    raise ValueError('OpenBSD remounted a different FFSv2 backing')
                save_record(ready_path, result)
                result |= {'previous_release': previous_release}
            elif previous != result:
                raise ValueError('OpenBSD plain FFS differs from its original mounted identity')
        guard_owner(owner, **guard_options)
        return result
    finally:
        os.close(descriptor)


def administrator_openbsd_plain_ffs_source(filesystem='ufs2', *, allow_reboot=False):
    if filesystem not in OPENBSD_PLAIN_BACKINGS or (allow_reboot and filesystem != 'ufs2'):
        raise ValueError('OpenBSD plain FFS requires its assigned native filesystem')
    source = ('import fcntl,json,os,platform,re,stat,struct,sys,time\nfrom pathlib import Path\n'
              'from contextlib import contextmanager\n_probe_children=[]\nVND_QUERY=struct.Struct("@1024siIQ")\n')
    for name in ('OPENBSD_PLAIN_FFS_BASE', 'OPENBSD_PLAIN_BACKINGS', 'OPENBSD_NTFS_FORMAT', 'OPENBSD_NTFS_MOUNT',
                 'PLAIN_FFS_BYTES', 'PLAIN_FFS_SECTORS', 'PLAIN_FFS_OFFSET',
                 'VNDIOCGET', 'FFS1_OFFSET', 'FFS2_OFFSET', 'SUPERBLOCK_SIZE'):
        source += f'{name}={globals()[name]!r}\n'
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_identity,
                 confirmed_bsd_handoff, guard_owner,
                 save_record, NativeProbeTimeout, native_query, openbsd_fixture_queries, bsd_active_references,
                 parse_native_mounts, parse_disks, vnode_nodes, storage_source_record, mount_root_metadata,
                 open_mount_directory, node_identity, raw_node, vnode_backing_identity, ffs1_identity, ffs2_identity,
                 raw_ffs1_identity, raw_ffs2_identity, observe_openbsd_mount, openbsd_crypto_released,
                 decode_ntfs_boot_sector, openbsd_plain_ffs_label, openbsd_exchange_writer,
                 openbsd_plain_ntfs_daemon, openbsd_plain_ffs_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += f'\nOPENBSD_INNER_FILESYSTEM={filesystem!r}\nALLOW_REBOOT={allow_reboot!r}\n'
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('OpenBSD plain FFS request exceeds its bound')
 print(json.dumps(openbsd_plain_ffs_operation(load_json(raw),filesystem=OPENBSD_INNER_FILESYSTEM,allow_reboot=ALLOW_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    return source
