"""Own one assigned plain DragonFly HAMMER2 partition during a directory case."""

import fcntl
import inspect
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile

from .bundles import load_json
from .dragonfly_luks1_chain import dragonfly_storage_read
from .dragonfly_partition import dragonfly_assigned_partition, dragonfly_disk_output
from .dragonfly_partition_guard import administrator_dragonfly_partition_source, dragonfly_partition_use
from .dragonfly_plain_hammer2 import DRAGONFLY_PLAIN_HAMMER2_BASE, HAMMER2_UUID, dragonfly_data_fsid
from .dragonfly_storage_fixture import dragonfly_fixture_queries
from .freebsd_state import parse_mounts
from .linux_guard import save_record
from .mount_paths import mount_root_metadata
from .mounted_identity import mount_unescape
from .native_probe import NativeProbeTimeout, native_query
from .pkg_guard import guard_owner, root_directory, root_path


def dragonfly_plain_partition_operation(request):
    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action', 'assignment'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in ('prepare', 'observe', 'retire')):
        raise ValueError('DragonFly plain partition requires the original assigned case request')
    owner = guard_owner(request['lock'])
    if owner['host_id'] != 'dragonflybsd':
        raise ValueError('DragonFly plain partition requires its own host lock')
    transaction, action, assignment = (request[name] for name in ('transaction', 'action', 'assignment'))
    base = Path(DRAGONFLY_PLAIN_HAMMER2_BASE) / transaction
    backing, payload = base / 'backing', base / 'payload'
    if action == 'prepare':
        try:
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

        def require_partition(*, mounted=False):
            if dragonfly_assigned_partition(assignment) != partition:
                raise ValueError('DragonFly plain partition no longer has its original device identity')
            dragonfly_partition_use(partition, mounted_at=str(backing) if mounted else None)
            guard_owner(owner)

        def mount_present():
            found = False
            for row in parse_mounts(dragonfly_disk_output('/sbin/mount', '-p')):
                path = mount_unescape(row['target'])
                if path == str(backing):
                    found = True
                elif (path == str(payload) or path.startswith((str(backing) + '/', str(payload) + '/'))):
                    if action != 'observe' or path != str(payload / 'mount'):
                        raise ValueError('DragonFly plain partition has a remaining nested mount')
            return found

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
            claim = {'lock': owner, 'transaction': transaction, 'assignment': assignment, 'partition': partition,
                     'underlay': mount_root_metadata(backing.lstat()), 'fsid': None}
            save_record(claim_path, claim)
            require_partition()
            device = partition['source']
            claim['fsid'] = dragonfly_data_fsid(native(['/sbin/newfs_hammer2', '-L', 'DATA', device]))
            save_record(claim_path, claim)
            require_partition()
            native(['/sbin/mount', '-t', 'hammer2', device + '@DATA', str(backing)])
        else:
            claim = load_json(root_path(claim_path, single=True).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction
                    or claim['assignment'] != assignment or retired_path.exists()):
                raise ValueError('DragonFly plain partition differs from its original transaction')
            partition = claim['partition']

        started = load_json(root_path(ready_path, single=True).read_bytes()) if ready_path.exists() else None
        if action == 'retire':
            if os.path.lexists(payload):
                if (started is None or started['payload'] != {'path': str(payload), **mount_root_metadata(payload.lstat())}
                        or set(child.name for child in payload.iterdir()) - {'mount'}):
                    raise ValueError('DragonFly plaintext mount parent changed before retirement')
            if mount_present():
                mounted = observe()
                if started is not None and mounted != started['backing']:
                    raise ValueError('DragonFly plain partition changed before ordinary unmount')
                native(['/sbin/umount', str(backing)])
            require_partition()
            if mount_present() or mount_root_metadata(backing.lstat()) != claim['underlay'] or any(backing.iterdir()):
                raise ValueError('DragonFly plain partition did not return to its original empty underlay')
            if os.path.lexists(payload):
                point = payload / 'mount'
                if os.path.lexists(point):
                    point.rmdir()
                payload.rmdir()
            backing.rmdir()
            result = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'idle_partition': partition}
            save_record(retired_path, result)
        else:
            mount_present()
            mounted = observe()
            directory = backing / 'data'
            gid = pwd.getpwuid(owner['uid']).pw_gid
            if action == 'prepare':
                for path in (directory, payload):
                    path.mkdir(mode=0o700)
                    os.chown(path, owner['uid'], gid)
                    path.chmod(0o700)
            data, plain = (mount_root_metadata(path.lstat()) for path in (directory, payload))
            if (any((info['uid'], info['gid'], info['mode']) != (owner['uid'], gid, 0o40700) for info in (data, plain))
                    or data['device'] != mounted['root']['device']):
                raise ValueError('DragonFly plain partition differs from the original writable login directory')
            result = {'schema': 1, 'transaction': transaction, 'status': 'ready', 'backing': mounted,
                      'directory': {'path': str(directory), **data}, 'payload': {'path': str(payload), **plain}}
            if action == 'prepare':
                save_record(ready_path, result)
            elif result != started:
                raise ValueError('DragonFly plain partition differs from the original mounted identity')
        guard_owner(owner)
        return result
    finally:
        os.close(descriptor)


def administrator_dragonfly_plain_partition_source():
    source = administrator_dragonfly_partition_source().rsplit('\ntry:\n', 1)[0] + '\n'
    source += 'import fcntl,pwd,tempfile,time\n_probe_children=[]\n'
    source += f'DRAGONFLY_PLAIN_HAMMER2_BASE={DRAGONFLY_PLAIN_HAMMER2_BASE!r}\nHAMMER2_UUID={HAMMER2_UUID!r}\n'
    functions = (root_directory, save_record, mount_root_metadata, NativeProbeTimeout, native_query, dragonfly_fixture_queries,
                 dragonfly_storage_read, dragonfly_data_fsid, dragonfly_plain_partition_operation)
    source += '\n'.join(inspect.getsource(function) for function in functions)
    return source + '''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('DragonFly plain partition request exceeds its bound')
 print(json.dumps(dragonfly_plain_partition_operation(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,NativeProbeTimeout) as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)},sort_keys=True),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
