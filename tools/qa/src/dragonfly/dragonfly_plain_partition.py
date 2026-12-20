"""Own one assigned or virtual plain DragonFly HAMMER2 partition during a directory case."""

import fcntl
import inspect
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile

from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.bundles import load_json
from .dragonfly_luks1_chain import dragonfly_storage_read
from .dragonfly_partition import dragonfly_assigned_partition, dragonfly_disk_output
from .dragonfly_partition_guard import administrator_dragonfly_partition_source, dragonfly_partition_use
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_HAMMER2_BASE, HAMMER2_IMAGE_BYTES, HAMMER2_UUID, dragonfly_data_fsid
from .dragonfly_state import parse_disks
from .dragonfly_storage_fixture import dragonfly_fixture_queries
from .dragonfly_virtual_partition import DragonFlyVirtualPartition, VIRTUAL_DISK_BYTES
from .dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity, read_dragonfly_vnode
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import confirmed_pkg_handoff, guard_owner, pkg_boot_identity, root_directory, root_path
from lurker_lab.suites.planning.qualification_scope import DIRECTORY_ENGINES


def same_reopened_partition(previous, current):
    if previous.get('medium') == 'virtual-disk':
        # Each boot reserves a new clone. Only its two verified nodes can change.
        if any(not re.fullmatch(r'/dev/vn(?:0|[1-9][0-9]{0,7})', item['disk'])
               or item['source'] != item['disk'] + 's1' for item in (previous, current)):
            return False
        return previous | {key: current[key] for key in ('disk', 'disk_node', 'source', 'node')} == current
    # devfs nodes are recreated at boot. Keep the device numbers, disk serial,
    # GPT identity and geometry fixed, and recheck both nodes on the new boot.
    expected = dict(previous)
    for name in ('disk_node', 'node'):
        expected[name] = previous[name] | {key: current[name][key] for key in ('device', 'inode')}
    return expected == current


def same_reopened_assignment(previous, current):
    old, new = previous['backing'], current['backing']
    if previous['boot'] == current['boot'] or not same_reopened_partition(old['partition'], new['partition']):
        return False
    device = new['root']['device']
    expected = previous | {
        'boot': current['boot'],
        'backing': old | {'root': old['root'] | {'device': device}, 'partition': new['partition']},
        'engines': {name: item | {'directory': item['directory'] | {'device': device}}
                    for name, item in previous['engines'].items()},
    }
    return current == expected


def dragonfly_plain_partition_operation(request, *, allow_reboot=False, virtual_disk=False):
    actions = {'prepare', 'observe', 'retire'}
    if allow_reboot:
        actions.add('reopen')
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action', 'assignment'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or virtual_disk is not (request['assignment'] is None) or request['action'] not in actions):
        raise ValueError('DragonFly plain partition requires the original assigned case request')
    boot_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **boot_options)
    boot = pkg_boot_identity() if allow_reboot else None
    if owner['host_id'] != 'dragonflybsd':
        raise ValueError('DragonFly plain partition requires its own host lock')
    transaction, action, assignment = (request[name] for name in ('transaction', 'action', 'assignment'))
    base = Path(DRAGONFLY_PLAIN_HAMMER2_BASE) / transaction
    backing = base / 'backing'
    pairs = {'single': (backing / 'data', base / 'payload')}
    if allow_reboot:
        # Keep each complete mountpoint within the 80-byte statfs field.
        pairs = {name: (backing / ('data-' + name), base / name) for name in DIRECTORY_ENGINES}
    payloads = [pair[1] for pair in pairs.values()]
    if action == 'prepare':
        try:
            if virtual_disk:
                parent = base.parent if base.parent.exists() else base.parent.parent
                space = os.statvfs(root_path(parent, True))
                free = space.f_bavail * space.f_frsize
                if free < VIRTUAL_DISK_BYTES:
                    return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(parent),
                            'required_bytes': VIRTUAL_DISK_BYTES, 'available_bytes': free}
                for tool in ('/sbin/gpt', '/sbin/diskinfo', '/usr/sbin/vnconfig', '/sbin/newfs_hammer2', '/sbin/hammer2'):
                    root_path(tool, single=True)
            else:
                partition = dragonfly_assigned_partition(assignment)
                dragonfly_partition_use(partition)
        except (OSError, ValueError, TypeError, subprocess.TimeoutExpired) as error:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked',
                    'capability': 'verified-idle-dragonfly-gpt-partition', 'problem': str(error)}
        root_directory(base.parent, 0o755)
        base.mkdir(mode=0o755)
        base.chmod(0o755)
    root_path(base, True)
    journal = root_directory(base / 'journal')
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / 'guard', single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        query = dragonfly_fixture_queries(Path(tempfile.mkdtemp(prefix=action + '-', dir=journal)))
        claim_path, ready_path, retired_path = (journal / name for name in ('assigned.json', 'ready.json', 'retired.json'))

        def native(argv):
            return dragonfly_storage_read(query, argv)

        def guard():
            guard_owner(owner, **boot_options)

        lease = DragonFlyVirtualPartition(journal, native, query, guard) if virtual_disk else None

        def require_partition(*, mounted=False):
            current = (lease.observe(partition['disk'], partition['image'], partition['partition_uuid'])
                       if lease else dragonfly_assigned_partition(assignment))
            if current != partition:
                raise ValueError('DragonFly plain partition no longer has its original device identity')
            dragonfly_partition_use(partition, mounted_at=str(backing) if mounted else None)
            guard()

        def mount_present():
            found = False
            for row in parse_mounts(dragonfly_disk_output('/sbin/mount', '-p')):
                path = mount_unescape(row['target'])
                if path == str(backing):
                    found = True
                elif path == str(base) or path.startswith(str(base) + '/'):
                    if action != 'observe' or path not in {str(payload / 'mount') for payload in payloads}:
                        raise ValueError('DragonFly plain partition has a remaining nested mount')
            return found

        def require_quiet():
            paths = [str(backing), *map(str, payloads)]
            if active_references(paths, query, product_wide=False)['processes']:
                raise ValueError('DragonFly partition has remaining process references')

        def require_underlay():
            if mount_present() or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir()):
                raise ValueError('DragonFly plain partition requires its original empty underlay')

        def observe():
            require_partition(mounted=True)
            fsid = native(['/sbin/hammer2', '-s', str(backing), 'pfs-fsid', 'DATA']).strip()
            cluster = native(['/sbin/hammer2', '-s', str(backing), 'pfs-clid', 'DATA']).strip()
            if fsid != claim['fsid'] or re.fullmatch(HAMMER2_UUID, cluster) is None or not int(cluster.replace('-', ''), 16):
                raise ValueError('DragonFly DATA mount differs from its formatted filesystem')
            root = mount_root_metadata(backing.lstat())
            if root['uid'] != 0 or root['mode'] != 0o40755:
                raise ValueError('DragonFly assigned backing lost its original root identity')
            require_partition(mounted=True)
            return {'partition': partition, 'root': root,
                    'superblock': {'filesystem': 'hammer2', 'pfs_fsid': fsid, 'cluster_uuid': cluster}}

        if action == 'prepare':
            backing.mkdir(mode=0o700)
            if lease:
                if mount_present():
                    raise ValueError('DragonFly private disk already has a mount')
                partition = lease.create()
            claim = {'lock': owner, 'transaction': transaction, 'assignment': assignment, 'partition': partition,
                     'underlay': mount_root_metadata(backing.lstat()), 'fsid': None}
            if allow_reboot:
                claim['boot'] = boot
            save_record(claim_path, claim)
            require_partition()
            device = partition['source']
            claim['fsid'] = dragonfly_data_fsid(native(['/sbin/newfs_hammer2', '-L', 'DATA', device]))
            save_record(claim_path, claim)
            require_underlay()
            require_partition()
            native(['/sbin/mount', '-t', 'hammer2', device + '@DATA', str(backing)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction
                    or claim['assignment'] != assignment or ('boot' in claim) != allow_reboot or retired_path.exists()):
                raise ValueError('DragonFly plain partition differs from its original transaction')
            partition = claim['partition']

        started = load_json(root_path(ready_path, single=True).read_bytes()) if ready_path.exists() else None
        if allow_reboot and action != 'prepare':
            if action == 'reopen':
                marker = root_path('/var/db/lurker/lab/active/reboot-handoff/from', single=True)
                intent = journal / 'reopen.intent.json'
                if (started is None or claim['boot'] != started['boot'] or boot in {started['boot'], owner['boot']}
                        or started['boot'] != marker.read_text().strip() or os.path.lexists(intent)
                        or started['backing']['partition'] != partition):
                    raise ValueError('DragonFly reboot requires the released original partition and confirmed handoff')
                for name, (_, payload) in pairs.items():
                    if started['engines'][name]['payload'] != {'path': str(payload), **mount_root_metadata(payload.lstat())}:
                        raise ValueError('DragonFly plaintext mount parent changed before reopen')
                require_underlay()
                if lease:
                    require_quiet()
                    lease.verify_image(partition['image'])
                    save_record(intent, {'from': started['boot'], 'boot': boot})
                    current = lease.attach(partition['image'], partition['partition_uuid'])
                else:
                    current = dragonfly_assigned_partition(assignment)
                if not same_reopened_partition(partition, current):
                    raise ValueError('DragonFly reboot changed the original GPT partition')
                partition = current
                require_underlay()
                require_partition()
                if not lease:
                    save_record(intent, {'from': started['boot'], 'boot': boot})
                native(['/sbin/mount', '-t', 'hammer2', partition['source'] + '@DATA', str(backing)])
            elif claim['boot'] != boot or (started is not None and started['boot'] != boot):
                raise ValueError('DragonFly partition must be reopened on the confirmed boot')
        if action == 'retire':
            for name, (_, payload) in pairs.items():
                if os.path.lexists(payload):
                    original = started['engines'][name] if allow_reboot and started else started
                    if (original is None or original['payload'] != {'path': str(payload), **mount_root_metadata(payload.lstat())}
                            or set(child.name for child in payload.iterdir()) - {'mount'}):
                        raise ValueError('DragonFly plaintext mount parent changed before retirement')
            if lease:
                require_quiet()
            if mount_present():
                mounted = observe()
                if started is not None and mounted != started['backing']:
                    raise ValueError('DragonFly plain partition changed before ordinary unmount')
                native(['/sbin/umount', str(backing)])
            require_partition()
            require_underlay()
            if lease:
                require_quiet()
                lease.retire(partition)
            guard()
            for payload in payloads:
                if os.path.lexists(payload):
                    point = payload / 'mount'
                    if os.path.lexists(point):
                        point.rmdir()
                    payload.rmdir()
            backing.rmdir()
            result = {'schema': 1, 'transaction': transaction, 'status': 'retired'}
            result['released_partition' if lease else 'idle_partition'] = partition
            save_record(retired_path, result)
        else:
            mount_present()
            mounted = observe()
            gid = pwd.getpwuid(owner['uid']).pw_gid
            engines = {}
            for name, (directory, payload) in pairs.items():
                if action == 'prepare':
                    for path in (directory, payload):
                        path.mkdir(mode=0o700)
                        os.chown(path, owner['uid'], gid)
                        path.chmod(0o700)
                data, plain = (mount_root_metadata(path.lstat()) for path in (directory, payload))
                if (any((info['uid'], info['gid'], info['mode']) != (owner['uid'], gid, 0o40700) for info in (data, plain))
                        or data['device'] != mounted['root']['device']):
                    raise ValueError('DragonFly plain partition differs from the original writable login directory')
                engines[name] = {'directory': {'path': str(directory), **data}, 'payload': {'path': str(payload), **plain}}
            result = {'schema': 1, 'transaction': transaction, 'status': 'ready', 'backing': mounted}
            result.update({'boot': boot, 'engines': engines} if allow_reboot else engines['single'])
            if action == 'reopen':
                if not same_reopened_assignment(started, result):
                    raise ValueError('DragonFly assigned filesystem or directory identities changed on reboot')
                save_record(claim_path, claim | {'partition': partition, 'boot': boot})
                save_record(ready_path, result)
            elif action == 'prepare':
                save_record(ready_path, result)
            elif result != started:
                raise ValueError('DragonFly plain partition differs from the original mounted identity')
        guard_owner(owner, **boot_options)
        return result
    finally:
        os.close(descriptor)


def administrator_dragonfly_plain_partition_source(*, allow_reboot=False, virtual_disk=False):
    source = administrator_dragonfly_partition_source().rsplit('\ntry:\n', 1)[0] + '\n'
    source += 'import fcntl,pwd,struct,tempfile,time\n_probe_children=[]\n'
    source += f'DRAGONFLY_PLAIN_HAMMER2_BASE={DRAGONFLY_PLAIN_HAMMER2_BASE!r}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
    source += f'DIRECTORY_ENGINES={DIRECTORY_ENGINES!r}\nALLOW_REBOOT={allow_reboot!r}\n'
    source += f'VIRTUAL_DISK={virtual_disk!r}\nVIRTUAL_DISK_BYTES={VIRTUAL_DISK_BYTES}\nHAMMER2_IMAGE_BYTES={HAMMER2_IMAGE_BYTES}\n'
    functions = (active_references, storage_source_record, parse_disks, decode_dragonfly_vnode, read_dragonfly_vnode,
                 dragonfly_vnode_identity, DragonFlyVirtualPartition, confirmed_pkg_handoff, pkg_boot_identity,
                 same_reopened_partition, same_reopened_assignment,
                 root_directory, save_record, mount_root_metadata, NativeProbeTimeout, native_query, dragonfly_fixture_queries,
                 dragonfly_storage_read, dragonfly_data_fsid, dragonfly_plain_partition_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly plain partition request exceeds its bound')
 result=dragonfly_plain_partition_operation(load_json(raw),allow_reboot=ALLOW_REBOOT,virtual_disk=VIRTUAL_DISK)
 print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,NativeProbeTimeout) as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
