"""Own one plain DragonFly image for the directory cases."""

import inspect
import re

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.bundles import load_json
from .dragonfly_luks1_chain import dragonfly_storage_read
from .dragonfly_mount import read_dragonfly_mount
from .dragonfly_plain_fuse import (DRAGONFLY_PLAIN_FUSE, dragonfly_fuse_volume_identity, mount_dragonfly_plain_fuse,
                                  verify_dragonfly_plain_fuse_label)
from .dragonfly_state import parse_disks
from .dragonfly_storage_fixture import dragonfly_fixture_queries
from .dragonfly_ufs1_identity import dragonfly_ufs1_identity
from .dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity, read_dragonfly_vnode
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import (boot_fields, boot_matches, confirmed_pkg_handoff, pkg_boot_identity, guard_owner,
                        root_directory, root_path)


DRAGONFLY_PLAIN_HAMMER2_BASE = '/var/db/lurker-lab/dfly-h2'
HAMMER2_IMAGE_BYTES = 1024**3
UFS1_IMAGE_BYTES = 512 * 1024**2
HAMMER2_UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
DRAGONFLY_PLAIN_BACKINGS = ('hammer2', 'ufs1', *DRAGONFLY_PLAIN_FUSE)


def dragonfly_data_fsid(format_output):
    identifiers = re.findall(r'^PFS "DATA"\n[ \t]+clid ' + HAMMER2_UUID + r'\n[ \t]+fsid (' + HAMMER2_UUID + r')$', format_output, re.M)
    if len(identifiers) != 1 or not int(identifiers[0].replace('-', ''), 16):
        raise ValueError('DragonFly formatter did not create one identifiable HAMMER2 DATA filesystem')
    return identifiers[0]


def same_reopened_hammer2(previous, current):
    old, new = previous['backing'], current['backing']
    # Native device numbers can change during boot. The vnode binding, image
    # identity, PFS identifiers, directory inodes and permission bits must match.
    expected = previous | {
        'boot': current['boot'],
        'backing': old | {'vnode': old['vnode'] | {'rdev': new['vnode']['rdev']},
                          'root': old['root'] | {'device': new['root']['device']}},
        'directory': previous['directory'] | {'device': new['root']['device']},
    }
    return current == expected


def dragonfly_plain_backing_operation(request, *, filesystem='hammer2', allow_reboot=False):
    import fcntl
    import os
    from pathlib import Path
    import platform
    import pwd
    import struct
    import tempfile

    actions = {'prepare', 'observe', 'retire'}
    if allow_reboot:
        actions.add('reopen')
    if (filesystem not in DRAGONFLY_PLAIN_BACKINGS or (allow_reboot and filesystem != 'hammer2')
            or platform.system() != 'DragonFly' or platform.machine() != 'x86_64'
            or not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('DragonFly plain backing requires its fixed fixture action and filesystem')
    guard_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **guard_options)
    boot = pkg_boot_identity() if allow_reboot else None
    transaction, action = request['transaction'], request['action']
    base = Path(DRAGONFLY_PLAIN_HAMMER2_BASE) / transaction
    hammer2 = filesystem == 'hammer2'
    fuse = filesystem in DRAGONFLY_PLAIN_FUSE
    synthetic_owner = filesystem in ('exfat', 'ntfs')
    image_bytes = HAMMER2_IMAGE_BYTES if hammer2 else UFS1_IMAGE_BYTES
    mount_type = {'hammer2': 'hammer2', 'ufs1': 'ufs'}.get(filesystem, 'fuse')
    suffix = '@DATA' if hammer2 else ''
    gid = pwd.getpwuid(owner['uid']).pw_gid
    options = f"rw,uid={owner['uid']},gid={gid},umask=077"
    if action == 'prepare':
        space = os.statvfs(base.parent.parent)
        free = space.f_bavail * space.f_frsize
        if free < image_bytes:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(base.parent.parent),
                    'required_bytes': image_bytes, 'available_bytes': free}
        root_directory(base.parent, 0o755)
        # The login's descriptor observer opens every ancestor read-only.
        base.mkdir(mode=0o755)
        base.chmod(0o755)
    root_path(base, True)
    journal = root_directory(base / 'journal')
    image, backing, payload = journal / 'plain.img', base / 'backing', base / 'payload'
    label = base / 'fuse'
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / 'guard', single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        log = Path(tempfile.mkdtemp(prefix=action + '-', dir=journal))
        query = dragonfly_fixture_queries(log)

        def native(argv):
            return dragonfly_storage_read(query, argv)

        def idle(name):
            row = native(['/usr/sbin/vnconfig', '-l', name])
            if not row.startswith(name + ': ') or row.count('\n') != 1 or not row.endswith('\n'):
                raise ValueError('DragonFly vnode status differs from the assigned unit')
            return row == name + ': not in use\n'

        def nodes():
            result = {entry.name for entry in Path('/dev').iterdir() if re.fullmatch(r'vn(?:0|[1-9][0-9]{0,7})', entry.name)}
            disks = parse_disks(native(['/sbin/sysctl', '-n', 'kern.disks']))
            if not result or len(result) > 4096 or not {name for name in disks if re.fullmatch('vn[0-9]+', name)} <= result:
                raise ValueError('DragonFly native vnode inventory is absent or incomplete')
            return sorted(result)

        def binding():
            if storage_source_record(image.lstat()) != claim['source']:
                raise ValueError('DragonFly backing image differs from its original file')
            return dragonfly_vnode_identity(device, str(image))

        def mount():
            rows = parse_mounts(native(['/sbin/mount', '-p']))
            target, source = str(backing), str(label) if fuse else device + suffix
            allowed = {str(payload / 'mount')} if action == 'observe' else set()
            selected = [row for row in rows if mount_unescape(row['target']) == target or mount_unescape(row['source']) == source]
            for row in rows:
                path = mount_unescape(row['target'])
                if path not in allowed and (path == str(payload) or path.startswith((target + '/', str(payload) + '/'))):
                    raise ValueError('DragonFly preferences fixture has an unexpected nested mount')
            if not selected:
                return None
            if (len(selected) != 1 or mount_unescape(selected[0]['target']) != target
                    or mount_unescape(selected[0]['source']) != source or selected[0]['type'] != mount_type
                    or set(selected[0]['flags']) & {'rw', 'ro'} != {'rw'}):
                raise ValueError('DragonFly mount differs from its assigned writable backing')
            return selected[0]

        def observe(current):
            if current is None:
                raise ValueError('DragonFly plain fixture has no mounted backing')
            original = binding()
            evidence = {}
            if hammer2:
                fsid = native(['/sbin/hammer2', '-s', str(backing), 'pfs-fsid', 'DATA'])
                if fsid != root_path(journal / 'data-id', single=True).read_text():
                    raise ValueError('DragonFly HAMMER2 DATA differs from its formatted identity')
                superblock = {'filesystem': filesystem, 'pfs_fsid': fsid.strip()}
                if allow_reboot:
                    cluster = native(['/sbin/hammer2', '-s', str(backing), 'pfs-clid', 'DATA']).strip()
                    if re.fullmatch(HAMMER2_UUID, cluster) is None or not int(cluster.replace('-', ''), 16):
                        raise ValueError('DragonFly HAMMER2 DATA cluster identity is invalid')
                    superblock['cluster_uuid'] = cluster
            elif fuse:
                verify_dragonfly_plain_fuse_label(label)
                superblock = dragonfly_fuse_volume_identity(Path(device), filesystem, image_bytes)
                live = read_dragonfly_mount(str(backing))
                if (superblock != claim['superblock'] or live['source'] != str(label)
                        or live['filesystem'] != mount_type or live['readonly']):
                    raise ValueError('DragonFly FUSE backing differs from its original volume or mount')
                evidence['native_mount'] = live
            else:
                superblock = dragonfly_ufs1_identity(native(['/sbin/dumpfs', device]), image_bytes)
                live = read_dragonfly_mount(str(backing))
                if (superblock != claim['superblock'] or live['source'] != device or live['filesystem'] != mount_type
                        or live['readonly'] or superblock['mount_id'] != 'fsid:' + live['fsid']):
                    raise ValueError('DragonFly UFS1 differs from its formatted image or live mount')
            if binding() != original or mount() != current:
                raise ValueError('DragonFly backing changed during its native observation')
            root = mount_root_metadata(backing.lstat())
            if fuse and root != live['root']:
                raise ValueError('DragonFly backing root differs from the native FUSE descriptor')
            if synthetic_owner and (root['uid'], root['gid'], root['mode']) != (owner['uid'], gid, 0o40700):
                raise ValueError('DragonFly FUSE backing root is not private to the assigned login')
            if not synthetic_owner and (root['uid'] != 0 or root['mode'] != 0o40755):
                raise ValueError('DragonFly backing root owner or mode changed')
            return {'vnode': original, 'mount': current, 'root': root, 'superblock': superblock, **evidence}

        claim_path, ready_path, retired_path = (journal / name for name in ('claim.json', 'ready.json', 'retired.json'))
        if action == 'prepare':
            unit = next((name for name in nodes() if idle(name)), None)
            if unit is None:
                raise ValueError('DragonFly has no available native vnode unit')
            backing.mkdir(mode=0o700)
            if hammer2 or fuse:
                with image.open('xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    os.ftruncate(stream.fileno(), image_bytes)
                    os.fsync(stream.fileno())
                if fuse:
                    formatter, _ = DRAGONFLY_PLAIN_FUSE[filesystem]
                    root_path(formatter[0])
                    if query([*formatter, str(image)])['exit'] != 0:
                        raise ValueError('Format of the DragonFly FUSE backing image failed')
            else:
                seed = journal / 'empty-root'
                seed.mkdir(mode=0o755)
                seed.chmod(0o755)
                native(['/usr/sbin/makefs', '-t', 'ffs', '-s', str(image_bytes), '-o', 'version=1,bsize=32768,fsize=4096',
                        str(image), str(seed)])
                seed.rmdir()
                image.chmod(0o600)
            source = storage_source_record(root_path(image, single=True).stat())
            if source['mode'] != 0o100600 or source['bytes'] != image_bytes:
                raise ValueError('DragonFly backing image has the wrong native extent or mode')
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': source, 'unit': unit,
                     'mountpoint': str(backing), 'underlay': mount_root_metadata(backing.lstat())}
            if allow_reboot:
                claim['reboot'] = True
            if fuse:
                claim['filesystem'] = filesystem
                claim['superblock'] = dragonfly_fuse_volume_identity(image, filesystem, image_bytes)
            elif not hammer2:
                claim['filesystem'] = filesystem
                claim['superblock'] = dragonfly_ufs1_identity(native(['/sbin/dumpfs', str(image)]), image_bytes)
            save_record(claim_path, claim)
            device = '/dev/' + unit
            if storage_source_record(image.lstat()) != source or not idle(unit):
                raise ValueError('DragonFly image or free vnode changed before attach')
            native(['/usr/sbin/vnconfig', '-c', unit, str(image)])
            original = binding()
            if hammer2:
                fsid = dragonfly_data_fsid(native(['/sbin/newfs_hammer2', '-L', 'DATA', '-s', '1g', device]))
                with (journal / 'data-id').open('x') as stream:
                    stream.write(fsid + '\n')
            if binding() != original:
                raise ValueError('DragonFly vnode changed before mounting the plain backing')
            if fuse:
                mount_dragonfly_plain_fuse(log, filesystem, device, backing, label, options)
            else:
                native(['/sbin/mount', '-t', mount_type, device + suffix, str(backing)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            unit = claim['unit']
            if (claim['lock'] != owner or claim['transaction'] != transaction or claim['image'] != str(image)
                    or claim['mountpoint'] != str(backing) or claim.get('filesystem', 'hammer2') != filesystem
                    or claim.get('reboot', False) is not allow_reboot
                    or re.fullmatch(r'vn(?:0|[1-9][0-9]{0,7})', unit) is None
                    or retired_path.exists()):
                raise ValueError('DragonFly plain fixture differs from its original transaction')
            device = '/dev/' + unit
        current = mount()
        started = load_json(root_path(ready_path, single=True).read_bytes()) if ready_path.exists() else None

        def released():
            units = nodes()
            if not idle(unit) or mount() is not None:
                raise ValueError('DragonFly original image or mount is still in use')
            for name in units:
                _, _, packet = read_dragonfly_vnode('/dev/' + name)
                _, tag, dev, ino = struct.unpack('@i1024s4xI4xQ', packet)
                if tag[0] and (dev, ino) == (claim['source']['device'], claim['source']['inode']):
                    raise ValueError('DragonFly vnode still references the original image')
            return units

        def observe_release():
            checked = released()
            paths = [str(journal), str(backing), str(image), str(payload)]
            if fuse:
                paths.append(str(label))
            references = active_references(paths, query)
            if references['processes'] or released() != checked or storage_source_record(image.lstat()) != claim['source']:
                raise ValueError('DragonFly process or storage references remain after the fixture release')
            return {'kernel_vnodes': 0, 'process_references': 0, 'vnode_units_examined': checked,
                    'observed_processes': references['observed_processes']}

        if allow_reboot and action != 'prepare':
            if action != 'reopen' and (started is None or started['boot'] != boot):
                raise ValueError('DragonFly backing requires its original fixture after reboot')
            if action == 'reopen':
                marker = root_path('/var/db/lurker-lab/active/reboot-handoff/from', single=True)
                intent = journal / 'reopen.intent.json'
                if (started is None or started['boot'] == boot or started['boot'] != marker.read_text().strip()
                        or current is not None or os.path.lexists(intent)
                        or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir())
                        or started['payload'] != {'path': str(payload), **mount_root_metadata(payload.lstat())}):
                    raise ValueError('DragonFly reboot does not identify the original released backing')
                previous_release = observe_release()
                save_record(intent, {'from': started['boot'], 'boot': boot})
                native(['/usr/sbin/vnconfig', '-c', unit, str(image)])
                binding()
                native(['/sbin/mount', '-t', mount_type, device + suffix, str(backing)])
                current = mount()
        if action == 'retire':
            payload_exists = os.path.lexists(payload)
            if payload_exists:
                if (started is None or started['payload'] != {'path': str(payload), **mount_root_metadata(payload.lstat())}
                        or set(child.name for child in payload.iterdir()) - {'mount'}):
                    raise ValueError('DragonFly plaintext mount parent changed before retirement')
            if current is not None:
                observed = observe(current)
                if started is not None and observed != started['backing']:
                    raise ValueError('DragonFly native backing changed before close')
                native(['/sbin/umount', str(backing)])
            if mount() is not None or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir()):
                raise ValueError('DragonFly backing did not return to its original underlay')
            if not idle(unit):
                binding()
                native(['/usr/sbin/vnconfig', '-u', unit])

            release = observe_release()
            if payload_exists:
                point = payload / 'mount'
                if os.path.lexists(point):
                    point.rmdir()
                payload.rmdir()
            if fuse and os.path.lexists(label):
                verify_dragonfly_plain_fuse_label(label)
                label.unlink()
            image.unlink()
            backing.rmdir()
            result = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, result)
        else:
            observed = observe(current)
            directory = backing / 'data'
            if action == 'prepare':
                for path in (directory, payload):
                    path.mkdir(mode=0o700)
                    if path == payload or not synthetic_owner:
                        os.chown(path, owner['uid'], gid)
                        path.chmod(0o700)
            data, plain = (mount_root_metadata(path.lstat()) for path in (directory, payload))
            if (any((info['uid'], info['gid'], info['mode']) != (owner['uid'], gid, 0o40700) for info in (data, plain))
                    or data['device'] != observed['root']['device']):
                raise ValueError('DragonFly preferences paths have a different login owner or backing')
            result = {'schema': 1, 'transaction': transaction, 'status': 'ready', 'backing': observed,
                      'directory': {'path': str(directory), **data}, 'payload': {'path': str(payload), **plain}}
            if allow_reboot:
                result['boot'] = boot
            if action == 'prepare':
                save_record(ready_path, result)
            elif action == 'reopen':
                if not same_reopened_hammer2(started, result):
                    raise ValueError('DragonFly remounted a different HAMMER2 backing')
                save_record(ready_path, result)
                result |= {'previous_release': previous_release}
            elif result != started:
                raise ValueError('DragonFly plain fixture differs from its original mounted identity')
        guard_owner(owner, **guard_options)
        return result
    finally:
        os.close(descriptor)


def administrator_dragonfly_plain_backing_source(filesystem='hammer2', *, allow_reboot=False):
    if filesystem not in DRAGONFLY_PLAIN_BACKINGS:
        raise ValueError('DragonFly plain backing requires an assigned filesystem')
    source = 'import json,re,sys,time\nfrom pathlib import Path\n_probe_children=[]\n'
    source += f'FILESYSTEM={filesystem!r}\nALLOW_REBOOT={allow_reboot!r}\n'
    for name in ('DRAGONFLY_PLAIN_HAMMER2_BASE', 'HAMMER2_IMAGE_BYTES', 'UFS1_IMAGE_BYTES', 'HAMMER2_UUID',
                 'DRAGONFLY_PLAIN_FUSE', 'DRAGONFLY_PLAIN_BACKINGS'):
        source += f'{name}={globals()[name]!r}\n'
    functions = (unique_object, reject_constant, load_json, root_path, root_directory, boot_fields, boot_matches,
                 confirmed_pkg_handoff, pkg_boot_identity, guard_owner,
                 save_record, NativeProbeTimeout, native_query, dragonfly_fixture_queries, active_references,
                 parse_mounts, parse_disks, mount_unescape, storage_source_record, mount_root_metadata, open_mount_directory,
                 dragonfly_storage_read, read_dragonfly_vnode, decode_dragonfly_vnode, dragonfly_vnode_identity,
                 dragonfly_data_fsid, dragonfly_ufs1_identity, read_dragonfly_mount, decode_exfat_boot_sector,
                 decode_ext4_superblock, decode_ntfs_boot_sector, dragonfly_fuse_volume_identity, verify_dragonfly_plain_fuse_label,
                 mount_dragonfly_plain_fuse, same_reopened_hammer2, dragonfly_plain_backing_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source += '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly plain backing request exceeds its bound')
 print(json.dumps(dragonfly_plain_backing_operation(load_json(raw),filesystem=FILESYSTEM,allow_reboot=ALLOW_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    return source
