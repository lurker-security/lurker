"""Own FreeBSD storage fixture paths and observe actions made by installed Lurker."""

import inspect

from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .freebsd_md_backing import freebsd_md_backing
from .freebsd_md_identity import freebsd_md_units
from .freebsd_storage_identity import FREEBSD_GELI_FILESYSTEMS, administrator_freebsd_storage_source, observe_freebsd_storage
from .freebsd_storage_release import freebsd_storage_unreferenced, require_released_native_sessions
from .freebsd_fstat import freebsd_fstat_empty
from .freebsd_geli_profile import freebsd_geli_image_bytes, read_geli_smoke_profile
from .freebsd_state import parse_mounts
from .freebsd_zfs_identity import freebsd_vault_pool_exported, read_freebsd_zfs_filesystem
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.packages.pkg_guard import guard_owner, root_directory, root_path


FREEBSD_STORAGE_FIXTURE_BASE = '/srv/build/lurker/protected/lab/freebsd-storage-fixtures'


def freebsd_fixture_directories(claim, query, *, mounted=False):
    import os
    from pathlib import Path
    root_path('/sbin/mount')
    result = query(['/sbin/mount', '-p'])
    if result['exit'] != 0 or result['stderr']:
        raise ValueError('FreeBSD fixture mount inventory is unavailable')
    rows = parse_mounts(result['stdout'].decode('utf-8', 'strict'))
    for name in (('source_parent',) if mounted else ('source_parent', 'mountpoint')):
        path = claim[name]
        if name == 'source_parent' and claim.get('configured_close'):
            root_path(path, True)
        if any(mount_unescape(row['target']) == path or mount_unescape(row['target']).startswith(path + '/') for row in rows):
            raise ValueError('FreeBSD fixture leaf still has a native mount')
        descriptor = open_mount_directory(path)
        parent = None
        try:
            parent = open_mount_directory(str(Path(path).parent))
            if (mount_root_metadata(os.fstat(descriptor)) != claim[name + '_identity']
                    or os.fstat(descriptor).st_dev != os.fstat(parent).st_dev):
                raise ValueError('FreeBSD fixture leaf differs from its original private identity')
            if name == 'mountpoint' and os.listdir(descriptor):
                raise ValueError('FreeBSD original unmounted leaf is not empty')
        finally:
            if parent is not None: os.close(parent)
            os.close(descriptor)


def freebsd_fixture_source(claim):
    import os
    from pathlib import Path
    parent = open_mount_directory(claim['source_parent'])
    try:
        descriptor = os.open(Path(claim['image']).name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally: os.close(parent)
    try:
        record = storage_source_record(os.fstat(descriptor))
        expected_bytes = freebsd_geli_image_bytes(claim.get('profile_filesystem'))
        if (record['uid'] != claim['lock']['uid'] or record['gid'] != claim['gid'] or record['mode'] != 0o100600
                or record['links'] != 1 or record['bytes'] != expected_bytes
                or claim['source'] is not None and record != claim['source']):
            raise ValueError('FreeBSD fixture image differs from its original private caller source')
        sector_size = None if 'profile_filesystem' in claim else 4096
        profile = read_geli_smoke_profile(descriptor, sector_size=sector_size, expected_bytes=expected_bytes,
                                         credential=claim.get('profile_credential', 'passphrase'))
        if claim['profile'] is not None and profile != claim['profile']:
            raise ValueError('FreeBSD fixture GELI profile changed')
        if storage_source_record(os.lstat(claim['image'])) != record:
            raise ValueError('FreeBSD fixture image pathname changed during observation')
        return record, profile
    finally: os.close(descriptor)


def freebsd_fixture_operation(request, *, configured_close=False, filesystem='ufs2'):
    import fcntl
    import os
    from pathlib import Path
    import platform
    import pwd
    import re
    profile_filesystem = request.get('profile_filesystem') if isinstance(request, dict) else None
    profile_credential = request.get('profile_credential') if isinstance(request, dict) else None
    if (filesystem not in FREEBSD_GELI_FILESYSTEMS or filesystem != 'ufs2'
            and (configured_close or profile_filesystem is not None or profile_credential is not None)):
        raise ValueError('FreeBSD alternate filesystems require their own mounted GELI fixture')
    actions = {'prepare', 'inspect', 'bind-source', 'verify-closed', 'observe-open-write', 'observe-close-write',
               'observe-open-append', 'observe-close-append', 'observe-open-verify', 'observe-close-verify', 'retire'}
    if profile_filesystem is not None:
        if not isinstance(profile_filesystem, str) or profile_filesystem not in {'xfs', 'btrfs', 'ufs2'}:
            raise ValueError('unknown FreeBSD GELI profile filesystem')
        actions = {'prepare', 'inspect', 'bind-source', 'verify-closed', 'retire'}
    if profile_credential is not None and (profile_credential != 'keyfile' or profile_filesystem not in (None, 'ufs2')):
        raise ValueError('native GELI keyfile profile requires its fixed UFS2 fixture')
    if configured_close and (profile_filesystem is not None or profile_credential is not None):
        raise ValueError('configured close requires the default native GELI fixture')
    if (platform.system() != 'FreeBSD' or not isinstance(request, dict) or type(request.get('schema')) is not int
            or request['schema'] != 1 or not isinstance(request.get('action'), str) or request['action'] not in actions
            or not isinstance(request.get('transaction'), str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or set(request) != {'schema', 'lock', 'transaction', 'action'} |
                ({'expected_mount'} if request['action'].startswith('observe-open-') else set()) |
                ({'profile_credential'} if profile_credential is not None else set()) |
                ({'profile_filesystem'} if profile_filesystem is not None else set())):
        raise ValueError('FreeBSD fixture request differs from its fixed installed-case contract')
    owner = guard_owner(request['lock'])
    action, transaction = request['action'], request['transaction']
    prefix = Path(FREEBSD_STORAGE_FIXTURE_BASE) / transaction
    if action == 'prepare':
        root_directory(prefix.parent, 0o755)
        if os.path.lexists(prefix):
            raise ValueError('FreeBSD fixture preparation cannot repeat')
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
        journal = root_directory(prefix / 'journal')
        user = pwd.getpwuid(owner['uid'])
        for name in ('source', 'mnt'):
            leaf = prefix / name
            if name == 'source' and configured_close:
                root_directory(leaf, 0o755)
                continue
            leaf.mkdir(mode=0o700)
            os.chown(leaf, user.pw_uid, user.pw_gid)
            leaf.chmod(0o700)
        claim = {'schema': 1, 'scope': 'installed-freebsd-storage-fixture', 'lock': owner, 'transaction': transaction,
                 'gid': user.pw_gid, 'source_parent': str(prefix / 'source'), 'image': str(prefix / 'source/image'),
                 'mountpoint': str(prefix / 'mnt'), 'source_parent_identity': mount_root_metadata((prefix / 'source').lstat()),
                 'mountpoint_identity': mount_root_metadata((prefix / 'mnt').lstat()), 'source': None, 'profile': None}
        if profile_filesystem is not None:
            claim['profile_filesystem'] = profile_filesystem
        if profile_credential is not None:
            claim['profile_credential'] = profile_credential
        if configured_close:
            claim['configured_close'] = True
        if filesystem != 'ufs2':
            claim['filesystem'] = filesystem
        state = {'schema': 1, 'status': 'prepared', 'next_phase': 0, 'sequence': 0, 'pending_action': None,
                 'original_chain': None, 'current_chain': None}
        save_record(journal / 'claim.json', claim)
        save_record(journal / 'state.json', state)
    else:
        root_path(prefix, True)
        journal = root_path(prefix / 'journal', True)
    descriptor = os.open(journal / 'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        root_path(journal / 'guard')
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(journal / 'claim.json').read_bytes())
        state = load_json(root_path(journal / 'state.json').read_bytes())
        if (claim['scope'] != 'installed-freebsd-storage-fixture' or claim['lock'] != owner or claim['transaction'] != transaction
                or claim.get('profile_filesystem') != profile_filesystem or claim.get('profile_credential') != profile_credential
                or claim.get('configured_close', False) is not configured_close
                or claim.get('filesystem', 'ufs2') != filesystem
                or claim['image'] != str(prefix / 'source/image') or claim['source_parent'] != str(prefix / 'source')
                or claim['mountpoint'] != str(prefix / 'mnt') or state['status'] not in {'prepared', 'closed', 'open', 'retired'}
                or type(state['next_phase']) is not int or not 0 <= state['next_phase'] <= 3
                or type(state['sequence']) is not int or not 0 <= state['sequence'] < 1000000
                or state['pending_action'] is not None and state['pending_action'] not in actions):
            raise ValueError('FreeBSD fixture has a different original owner, paths, or state')
        if action == 'inspect':
            guard_owner(owner)
            return {'schema': 1, 'claim': claim, 'state': state}
        if state['pending_action'] is not None or state['status'] == 'retired':
            raise ValueError('FreeBSD fixture cannot repeat an uncertain or terminal action')
        phase = ('write', 'append', 'verify')[state['next_phase']] if state['next_phase'] < 3 else None
        if state['status'] == 'prepared':
            allowed = {'prepare', 'bind-source', 'retire'}
        elif state['status'] == 'closed':
            allowed = {'verify-closed', 'retire'} | ({'observe-open-' + phase} if phase else set())
        else:
            allowed = {'observe-close-' + phase} if phase else set()
        if (action not in allowed or action == 'prepare' and state['sequence'] != 0
                or action == 'bind-source' and claim['source'] is not None):
            raise ValueError('FreeBSD fixture action changed its original phase order')
        state.update(sequence=state['sequence'] + 1, pending_action=action)
        save_record(journal / 'state.json', state)
        counter = 0
        def query(argv):
            nonlocal counter
            counter += 1
            label = 'action-' + str(state['sequence']) + '-read-' + str(counter)
            observed = native_query(journal, label, argv, timeout=60, limit=32*1024**2)
            return {'exit': observed['exit'], 'stdout': Path(observed['stdout']['path']).read_bytes(),
                    'stderr': Path(observed['stderr']['path']).read_bytes()}

        def zfs_output(argv):
            root_path(Path(argv[0]).resolve(strict=True))
            value = query(argv)
            if value['exit'] != 0 or value['stderr'] or len(value['stdout']) > 16384:
                raise ValueError('FreeBSD fixture ZFS observation failed')
            return value['stdout'].decode('ascii', 'strict')

        if action == 'prepare':
            freebsd_fixture_directories(claim, query)
            if os.listdir(claim['source_parent']):
                raise ValueError('FreeBSD new source directory is not empty')
        elif action == 'bind-source':
            if state['status'] != 'prepared' or claim['source'] is not None:
                raise ValueError('FreeBSD fixture source cannot be rebound')
            freebsd_fixture_directories(claim, query)
            if os.listdir(claim['source_parent']) != ['image']:
                raise ValueError('FreeBSD product create left unexpected source entries')
            source, profile = freebsd_fixture_source(claim)
            candidate = claim | {'source': source, 'profile': profile}
            released = freebsd_storage_unreferenced(candidate, query)
            claim = candidate
            save_record(journal / 'claim.json', claim)
            state.update(status='closed', release=released)
        elif action == 'verify-closed':
            if state['status'] != 'closed' or claim['source'] is None:
                raise ValueError('FreeBSD closed observation requires its original bound source')
            freebsd_fixture_directories(claim, query)
            freebsd_fixture_source(claim)
            state['release'] = freebsd_storage_unreferenced(claim, query)
        elif action.startswith('observe-open-'):
            index = state['next_phase']
            if state['status'] != 'closed' or index >= 3 or action != 'observe-open-' + ('write', 'append', 'verify')[index]:
                raise ValueError('FreeBSD fixture open observation changed its original phase order')
            freebsd_fixture_directories(claim, query, mounted=True)
            source, profile = freebsd_fixture_source(claim)
            mounted = request['expected_mount']
            name = mounted.get('source') if isinstance(mounted, dict) else None
            if filesystem == 'hammer2' and isinstance(name, str):
                name = name.removesuffix('@DATA')
            elif filesystem == 'zfs':
                name = read_freebsd_zfs_filesystem(name, 536866816, zfs_output, geli=True)['vdev']
            match = re.fullmatch(r'/dev/(md(?:0|[1-9][0-9]{0,7}))\.eli', name) if isinstance(name, str) else None
            if match is None:
                raise ValueError('FreeBSD fixture caller mount does not name one GELI provider')
            chain = observe_freebsd_storage({'schema': 1, 'lock': owner, 'image': claim['image'], 'expected_image': source,
                                             'md': match[1], 'mountpoint': claim['mountpoint'], 'expected_mount': mounted},
                                            query, credential=claim.get('profile_credential', 'passphrase'), filesystem=filesystem)
            original = state['original_chain']
            if (chain['profile'] != profile or original is not None and
                    (original[filesystem]['filesystem_id'] != chain[filesystem]['filesystem_id'] or original['profile'] != profile
                     or filesystem == 'hammer2' and original[filesystem]['cluster_uuid'] != chain[filesystem]['cluster_uuid']
                     or filesystem == 'zfs' and any(original['zfs'][key] != chain['zfs'][key]
                                                    for key in ('pool', 'pool_guid', 'filesystem_bytes')))):
                raise ValueError('FreeBSD reopen changed the original filesystem or GELI profile')
            state.update(status='open', original_chain=original or chain, current_chain=chain)
        elif action.startswith('observe-close-'):
            index = state['next_phase']
            if state['status'] != 'open' or index >= 3 or action != 'observe-close-' + ('write', 'append', 'verify')[index]:
                raise ValueError('FreeBSD fixture close observation changed its original phase order')
            freebsd_fixture_directories(claim, query)
            freebsd_fixture_source(claim)
            chain = state['current_chain']
            if os.path.lexists(chain['md']['path']) or os.path.lexists(chain['geli']['path']):
                raise ValueError('FreeBSD original MD or GELI node remains after normal product close')
            if filesystem == 'zfs' and not freebsd_vault_pool_exported(chain['zfs']['pool'], zfs_output):
                raise ValueError('FreeBSD original GELI ZFS pool remains after normal product close')
            released = freebsd_storage_unreferenced(claim, query)
            state.update(status='closed', next_phase=index + 1, current_chain=None, release=released)
        elif action == 'retire':
            if state['status'] not in {'prepared', 'closed'}:
                raise ValueError('FreeBSD fixture cannot retire an open source')
            freebsd_fixture_directories(claim, query)
            if claim['source'] is None:
                if os.listdir(claim['source_parent']):
                    raise ValueError('FreeBSD fixture must retain unbound product files')
                root_path('/usr/bin/fstat')
                freebsd_fstat_empty([claim['source_parent'], claim['mountpoint']], query)
            else:
                freebsd_fixture_source(claim)
                if os.listdir(claim['source_parent']) != ['image']:
                    raise ValueError('FreeBSD retirement has unexpected source entries')
                state['release'] = freebsd_storage_unreferenced(claim, query)
                os.unlink(claim['image'])
            os.rmdir(claim['source_parent'])
            os.rmdir(claim['mountpoint'])
            state['status'] = 'retired'
        guard_owner(owner)
        state['pending_action'] = None
        save_record(journal / 'state.json', state)
        return {'schema': 1, 'claim': claim, 'state': state}
    finally: os.close(descriptor)


def administrator_freebsd_fixture_source(*, configured_close=False, filesystem='ufs2'):
    source = administrator_freebsd_storage_source(filesystem=filesystem).rsplit('\ntry:\n raw=', 1)[0]
    source += '\nimport stat\nFREEBSD_STORAGE_FIXTURE_BASE=' + repr(FREEBSD_STORAGE_FIXTURE_BASE) + '\n'
    source += 'CONFIGURED_CLOSE=' + repr(configured_close) + '\n'
    source += '\n'.join(inspect.getsource(function) for function in
                        (save_record, freebsd_md_units, freebsd_md_backing, freebsd_fstat_empty, freebsd_geli_image_bytes,
                         bounded_regular_file, require_released_native_sessions, freebsd_storage_unreferenced,
                         freebsd_vault_pool_exported,
                         freebsd_fixture_directories, freebsd_fixture_source, freebsd_fixture_operation))
    source += '''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('FreeBSD fixture request exceeds its bound')
 print(json.dumps(freebsd_fixture_operation(load_json(raw),configured_close=CONFIGURED_CLOSE,filesystem=FREEBSD_INNER_FILESYSTEM),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    if len(source.encode()) >= 128*1024:
        raise ValueError('FreeBSD fixture authority source exceeds its bound')
    return source
