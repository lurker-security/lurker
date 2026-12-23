"""Own S03/S04 fixture paths and observations without creating encrypted storage."""

import inspect

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.storage.encrypted_control import encrypted_control_unreferenced
from .linux_guard import guard_owner,root_directory,root_path,save_record
from .linux_loop_identity import storage_source_record
from .linux_vault_stage import vault_stage
from .linux_btrfs_identity import linux_btrfs_identity
from .linux_storage_identity import (administrator_storage_source, linux_mapper_identity, linux_profile_mapper,
                                     linux_storage_route, linux_tcrypt_mount_mapper, observe_linux_storage,
                                     read_tcrypt_geometry, require_storage_format)
from .linux_process_identity import linux_process_stat
from lurker_lab.common.mount_paths import mount_root_metadata,open_mount_directory
from lurker_lab.suites.storage.mounted_identity import linux_mount_identity
from .linux_luks1_profile import decode_luks1_profile, read_luks1_profile
from .linux_luks2_profile import read_luks2_profile
from lurker_lab.suites.storage.storage_commands import linux_create_cipher, linux_veracrypt_create_cipher


STORAGE_FIXTURE_BASE='/srv/build/lurker/protected/lab/storage-fixtures'


def storage_fixture_directories(claim, *, mounted=False):
    import os
    from pathlib import Path
    for name in (('source_parent',) if mounted else ('source_parent','mountpoint')):
        path=claim[name];descriptor=open_mount_directory(path)
        try:
            expected = claim[name + '_identity']
            if name == 'source_parent' and claim.get('configured_close') and claim['source'] is not None:
                root_path(path, True)
                expected = expected | {'uid': 0, 'gid': 0, 'mode': 0o40711}
            if mount_root_metadata(os.fstat(descriptor)) != expected:
                raise ValueError('installed storage fixture directory changed its original identity')
            # A prepared leaf must stay on its original parent mount. In
            # particular, an empty foreign bind mount must not pass retirement.
            parent=open_mount_directory(str(Path(path).parent))
            try:
                def mount_id(fd):
                    lines=Path('/proc/self/fdinfo',str(fd)).read_text().splitlines()
                    values=[row.split(':',1)[1].strip() for row in lines if row.startswith('mnt_id:')]
                    if len(values)!=1 or not values[0].isdigit():raise ValueError('fixture descriptor lacks its native mount ID')
                    return values[0]
                if mount_id(descriptor)!=mount_id(parent):raise ValueError('installed storage fixture leaf has a live mount')
            finally:os.close(parent)
            if name=='mountpoint' and os.listdir(descriptor):
                raise ValueError('installed storage mount leaf is not empty after normal close')
        finally:os.close(descriptor)


def protect_configured_close_directory(claim):
    import os
    from pathlib import Path

    source = Path(claim['source_parent'])
    root_path(source.parent, True)
    descriptor = open_mount_directory(str(source))
    try:
        expected = claim['source_parent_identity']
        if (mount_root_metadata(os.fstat(descriptor)) != expected
                or mount_root_metadata(source.lstat()) != expected):
            raise ValueError('configured close requires the original fixture source directory')
        os.fchown(descriptor, 0, 0)
        os.fchmod(descriptor, 0o711)
        os.fsync(descriptor)
        storage_fixture_directories(claim)
        if os.listdir(descriptor) != ['image'] or storage_fixture_source(claim) != (claim['source'], claim['profile']):
            raise ValueError('configured close source changed while protecting its directory')
    finally:
        os.close(descriptor)


def storage_fixture_source(claim):
    import os
    descriptor=os.open(claim['image'],os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        record=storage_source_record(os.fstat(descriptor))
        if (record['uid']!=claim['lock']['uid'] or record['gid']!=claim['gid'] or record['mode']!=0o100600
                or record['links']!=1 or record['bytes']!=536870912
                or (claim['source'] is not None and record!=claim['source'])):
            raise ValueError('installed storage image differs from its private original source')
        if claim.get('luks_format') == 'tcrypt':
            profile = read_tcrypt_geometry(descriptor)
        else:
            backend, cipher = linux_create_cipher(claim.get('metadata_profile'))
            if claim.get('luks_format') == 'luks1':
                backend = 'luks1'
            reader = read_luks1_profile if backend == 'luks1' else read_luks2_profile
            profile = reader(descriptor, cipher=cipher)
        if claim['profile'] is not None and profile!=claim['profile']:
            raise ValueError('installed storage metadata differs from its original created profile')
        if storage_source_record(os.lstat(claim['image']))!=record:
            raise ValueError('installed storage image pathname changed during source admission')
        return record,profile
    finally:os.close(descriptor)


def storage_fixture_reboot_filesystems(claim):
    import os
    from pathlib import Path

    # The append mount covers its leaf. Read the persistent filesystem from its parent.
    return {'source': os.statvfs(claim['image']).f_fsid,
            'source_parent': os.statvfs(claim['source_parent']).f_fsid,
            'mount_underlay': os.statvfs(Path(claim['mountpoint']).parent).f_fsid}


def storage_fixture_reboot(action, claim, state, boot):
    import os
    from pathlib import Path

    if state['status'] != 'open' or state['next_phase'] != 1:
        raise ValueError('the reboot requires the original open append phase')
    chain = state['current_chain']
    if action == 'reboot-ready':
        if 'reboot_from' in state or chain['boot'] != boot:
            raise ValueError('the reboot requires a new request on the current mounted boot')
        storage_fixture_directories(claim, mounted=True)
        storage_fixture_source(claim)
        filesystems = storage_fixture_reboot_filesystems(claim)
        if not all(filesystems.values()):
            raise ValueError('installed storage could not verify its original fixture filesystems')
        state['reboot_from'] = boot
        state['reboot_filesystems'] = filesystems
        return claim

    previous = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from').read_text().strip()
    if state.get('reboot_from') != previous or chain['boot'] != previous or previous == boot:
        raise ValueError('the confirmed reboot differs from the original open append phase')
    filesystems = state.get('reboot_filesystems')
    if filesystems is not None:
        if storage_fixture_reboot_filesystems(claim) != filesystems:
            raise ValueError('installed storage reboot changed its original fixture filesystems')
        claim = claim | {
            'source': claim['source'] | {'device': os.lstat(claim['image']).st_dev},
            'source_parent_identity': claim['source_parent_identity'] | {'device': os.lstat(claim['source_parent']).st_dev},
            'mountpoint_identity': claim['mountpoint_identity'] | {'device': os.lstat(claim['mountpoint']).st_dev},
        }
    storage_fixture_directories(claim)
    storage_fixture_source(claim)
    if filesystems is not None and storage_fixture_reboot_filesystems(claim) != filesystems:
        raise ValueError('installed storage reboot changed its original fixture filesystems during observation')
    if os.path.lexists(Path('/dev/mapper') / chain['mapper']['name']):
        raise ValueError('the original encrypted mapper remains after reboot')
    released = encrypted_control_unreferenced(claim)
    state.update(status='closed', next_phase=2, current_chain=None, release=released, reboot_after=boot, boot=boot)
    return claim


def preserve_failed_stage(claim, journal, expected=None):
    """Keep an unused helper stage in the original private journal. Never publish or delete it."""
    import os
    from pathlib import Path

    stage, source = vault_stage(claim['image'], 0)
    if expected is not None and expected != source:
        raise ValueError('The failed stage differs from the file held by the helper.')
    folder = Path(stage).parent
    if source['gid'] != 0 or source['device'] != claim['source_parent_identity']['device']:
        raise ValueError('The failed stage has a different group or filesystem.')
    parent = open_mount_directory(claim['source_parent'])
    try:
        if (mount_root_metadata(os.fstat(parent)) != claim['source_parent_identity']
                or os.listdir(parent) != [folder.name] or os.path.lexists(journal / 'failed-create')):
            raise ValueError('The original private source directory changed.')
        private = open_mount_directory(str(folder))
        try:
            def current():
                return (os.listdir(private) == ['container']
                        and os.path.samestat(os.fstat(private), os.stat(folder.name, dir_fd=parent, follow_symlinks=False))
                        and storage_source_record(os.stat('container', dir_fd=private, follow_symlinks=False)) == source)
            if not current():
                raise ValueError('The original failed stage is unavailable.')
            released = encrypted_control_unreferenced({'source': source})
            if not current():
                raise ValueError('The failed stage changed during the release checks.')
            destination = journal / 'failed-create'
            os.rename(folder.name, destination, src_dir_fd=parent)
            if (not os.path.samestat(os.fstat(private), destination.lstat()) or os.listdir(parent)
                    or storage_source_record((destination / 'container').lstat()) != source):
                raise ValueError('The journal does not hold the original stage.')
            return {'source': source, 'release': released}
        finally:
            os.close(private)
    finally:
        os.close(parent)


def storage_fixture_operation(request, *, allow_ufs=False, allow_metadata=False, native_filesystem=None,
                              luks_format='luks2', configured_close=False, allow_reboot=False):
    import fcntl
    import os
    from pathlib import Path
    import pwd
    import re
    fields = {'schema','lock','transaction','action'}
    optional = {'metadata_profile'} if allow_metadata else {'filesystem'}
    actions = {'prepare','inspect','bind-source','verify-closed','observe-open-write','observe-close-write',
               'observe-open-append','observe-close-append','observe-open-verify','observe-close-verify','retire'}
    if not (allow_ufs or allow_metadata or native_filesystem or configured_close or allow_reboot) and luks_format == 'luks2':
        actions.add('preserve-stage')
        if isinstance(request, dict) and request.get('action') == 'preserve-stage':
            optional = {'failed_source'}
            if 'failed_source' in request and not isinstance(request['failed_source'], dict):
                raise ValueError('Invalid failed source record.')
    reboot_actions = {'reboot-ready', 'observe-reboot'}
    if allow_reboot:
        actions.update(reboot_actions)
    if (not isinstance(request,dict) or set(request) not in (fields, fields | optional)
            or type(request['schema']) is not int or request['schema']!=1
            or not isinstance(request['transaction'],str) or re.fullmatch('[a-f0-9]{32}',request['transaction']) is None
            or request['action'] not in actions):
        raise ValueError('installed storage fixture request differs from its fixed contract')
    metadata = request.get('metadata_profile')
    if allow_metadata:
        if (metadata is None or request['action'] not in {'prepare', 'inspect', 'bind-source', 'verify-closed', 'retire'}):
            raise ValueError('metadata fixture requires its original closed-file profile and action')
        validator = linux_veracrypt_create_cipher if luks_format == 'tcrypt' else linux_create_cipher
        validator(metadata)
    owner=guard_owner(request['lock'], allow_confirmed_reboot=allow_reboot)
    action=request['action'];transaction=request['transaction']
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip() if allow_reboot else None
    route=linux_storage_route(request,owner,allow_ufs=allow_ufs,native_filesystem=native_filesystem)
    kind=route['type']
    route_field={'filesystem':route} if kind!='btrfs' else {}
    require_storage_format(luks_format, native_filesystem, allow_ufs)
    if allow_metadata and (luks_format == 'luks1' or kind != 'btrfs'):
        raise ValueError('installed storage format is outside its frozen fixture route')
    if configured_close and (kind != 'btrfs' or luks_format != 'luks2' or allow_metadata):
        raise ValueError('configured close requires the default native LUKS2 fixture')
    if allow_reboot and (kind != 'btrfs' or configured_close or allow_metadata):
        raise ValueError('reboot requires an assigned native Btrfs fixture')
    format_field={'luks_format':luks_format} if luks_format != 'luks2' else {}
    close_field = {'configured_close': True} if configured_close else {}
    reboot_field = {'reboot': True} if allow_reboot else {}
    base=Path(STORAGE_FIXTURE_BASE);prefix=base/transaction
    if action=='prepare':
        root_directory(base,0o755)
        if os.path.lexists(prefix):raise ValueError('installed storage fixture cannot repeat its original preparation')
        prefix.mkdir(mode=0o755);prefix.chmod(0o755);journal=root_directory(prefix/'journal')
        user=pwd.getpwuid(owner['uid']);leaves={}
        for name in ('source','mnt'):
            leaf=prefix/name;leaf.mkdir(mode=0o700);os.chown(leaf,user.pw_uid,user.pw_gid);leaf.chmod(0o700)
            leaves[name]=str(leaf)
        claim={'schema':1,'scope':'installed-storage-fixture','lock':owner,'transaction':transaction,'gid':user.pw_gid,
               'source_parent':leaves['source'],'image':str(prefix/'source/image'),'mountpoint':leaves['mnt'],
               'source_parent_identity':mount_root_metadata(os.lstat(leaves['source'])),
               'mountpoint_identity':mount_root_metadata(os.lstat(leaves['mnt'])),'source':None,'profile':None,
               **route_field, **format_field, **close_field, **reboot_field,
               **({'metadata_profile': metadata} if metadata is not None else {})}
        state={'schema':1,'status':'prepared','next_phase':0,'original_chain':None,'current_chain':None}
        if allow_reboot:
            state['boot'] = boot
        save_record(journal/'claim.json',claim);save_record(journal/'state.json',state)
    else:
        root_path(prefix,True);journal=root_path(prefix/'journal',True)
        claim=load_json(root_path(journal/'claim.json').read_bytes());state=load_json(root_path(journal/'state.json').read_bytes())
        if claim.get('filesystem') != route_field.get('filesystem'):
            raise ValueError('installed storage fixture changed its frozen filesystem')
        if claim.get('metadata_profile') != metadata:
            raise ValueError('installed storage fixture changed its original metadata profile')
        if claim.get('luks_format','luks2') != luks_format:
            raise ValueError('installed storage fixture changed its original encrypted format')
        if claim.get('configured_close', False) is not configured_close:
            raise ValueError('installed storage fixture changed its configured close policy')
        if claim.get('reboot', False) is not allow_reboot:
            raise ValueError('installed storage fixture changed its reboot policy')
        if (claim['scope']!='installed-storage-fixture' or claim['lock']!=owner or claim['transaction']!=transaction
                or claim['image']!=str(prefix/'source/image') or claim['source_parent']!=str(prefix/'source')
                or claim['mountpoint']!=str(prefix/'mnt')):
            raise ValueError('installed storage fixture has a different original owner or paths')
    descriptor=os.open(journal/'guard',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        root_path(journal/'guard');fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # Reload under the original journal lock; two observers cannot advance
        # from the same stale state. Inspect also takes this lock.
        claim=load_json(root_path(journal/'claim.json').read_bytes())
        state=load_json(root_path(journal/'state.json').read_bytes())
        if action=='inspect':
            guard_owner(owner, allow_confirmed_reboot=allow_reboot)
            return {'schema':1,'claim':claim,'state':state}
        if 'reboot_from' in state and 'reboot_after' not in state and action != 'observe-reboot':
            raise ValueError('installed storage fixture is waiting for its original reboot')
        if allow_reboot and action != 'observe-reboot' and state['boot'] != boot:
            raise ValueError('installed storage fixture belongs to a different boot')
        if action=='prepare':
            storage_fixture_directories(claim)
            if os.listdir(claim['source_parent']):raise ValueError('new installed storage source directory is not empty')
        elif action=='bind-source':
            if state['status']!='prepared' or claim['source'] is not None:
                raise ValueError('installed storage source cannot be rebound or recreated')
            storage_fixture_directories(claim)
            if os.listdir(claim['source_parent'])!=['image']:raise ValueError('installed storage create left unexpected source entries')
            source,profile=storage_fixture_source(claim)
            candidate=claim|{'source':source,'profile':profile}
            released=encrypted_control_unreferenced(candidate)
            if configured_close:
                protect_configured_close_directory(candidate)
            claim=candidate;save_record(journal/'claim.json',claim)
            state.update(status='closed',release=released)
        elif action=='verify-closed':
            if state['status']!='closed' or claim['source'] is None:
                raise ValueError('closed storage verification requires its original bound source')
            storage_fixture_directories(claim);storage_fixture_source(claim)
            state['release']=encrypted_control_unreferenced(claim)
        elif action in reboot_actions:
            claim = storage_fixture_reboot(action, claim, state, boot)
            if action == 'observe-reboot':
                save_record(journal/'claim.json',claim)
        elif action.startswith('observe-open-'):
            phases=('write','append','verify');index=state['next_phase']
            if state['status']!='closed' or not 0<=index<3 or action!='observe-open-'+phases[index]:
                raise ValueError('installed storage open observation changed the original phase order')
            # The mount leaf now has the product filesystem. Check the source
            # parent independently and let the mounted chain bind the new root.
            storage_fixture_directories(claim,mounted=True)
            source,profile=storage_fixture_source(claim)
            mount_descriptor=open_mount_directory(claim['mountpoint'])
            try:
                mounted=linux_mount_identity(claim['mountpoint'],mount_descriptor)
                if kind=='btrfs':
                    btrfs=linux_btrfs_identity(mount_descriptor)
                    mapper=linux_mapper_identity(btrfs['device_path'],luks_format=luks_format)
                elif luks_format == 'tcrypt':
                    mapper=linux_tcrypt_mount_mapper(mounted,kind)
                else:
                    mapper=linux_profile_mapper(profile,luks_format=luks_format)
            finally:os.close(mount_descriptor)
            chain_request={'schema':1,'lock':owner,'image':claim['image'],'expected_image':source,
                           'loop':mapper['loop'],'mountpoint':claim['mountpoint'],'expected_mount':mounted,**route_field}
            chain = observe_linux_storage(chain_request, allow_ufs=kind in ('ufs1', 'ufs2'),
                                          native_filesystem=native_filesystem, luks_format=luks_format,
                                          allow_confirmed_reboot=allow_reboot)
            if (profile!=chain['profile'] or mounted['root']['uid']!=owner['uid'] or mounted['root']['gid']!=claim['gid']
                    or mounted['root']['mode']!=0o40700):
                raise ValueError('installed storage mounted profile or private caller root differs from policy')
            original=state['original_chain']
            id_key='filesystem_uuid' if kind=='btrfs' else 'filesystem_id'
            if original is not None and (original[kind][id_key]!=chain[kind][id_key]
                                         or original['profile']!=chain['profile']):
                raise ValueError('installed storage reopen changed the original filesystem or encryption metadata')
            state.update(status='open',original_chain=original or chain,current_chain=chain)
        elif action.startswith('observe-close-'):
            phases=('write','append','verify');index=state['next_phase']
            if state['status']!='open' or not 0<=index<3 or action!='observe-close-'+phases[index]:
                raise ValueError('installed storage close observation changed the original phase order')
            storage_fixture_directories(claim);storage_fixture_source(claim)
            mapper=state['current_chain']['mapper']
            if os.path.lexists('/dev/mapper/'+mapper['name']) or os.path.lexists(mapper['path']):
                raise ValueError('installed storage original mapper remains after normal close')
            if kind=='ufs2':
                original=state['current_chain']['ufs2']['driver']['process']
                try:current=linux_process_stat(original['pid'])
                except (FileNotFoundError, ProcessLookupError):current=None
                if (current is not None and current['start_ticks']==original['start_ticks']
                        and current['state'] not in {'Z','X','x'}):
                    raise ValueError('installed UFS2 driver remains after normal close')
            released=encrypted_control_unreferenced(claim)
            if kind=='ufs2':
                released['ufs2_driver_terminal']=True
            state.update(status='closed',next_phase=index+1,current_chain=None,release=released)
        elif action in {'retire', 'preserve-stage'}:
            if state['status'] not in {'prepared','closed'}:raise ValueError('installed storage cannot retire an open or uncertain fixture')
            storage_fixture_directories(claim)
            if action == 'preserve-stage':
                if state['status'] != 'prepared' or state['next_phase'] != 0 or claim['source'] is not None:
                    raise ValueError('Only the initial unbound helper stage can be preserved.')
                state['preserved'] = preserve_failed_stage(claim, journal, request.get('failed_source'))
            elif claim['source'] is None:
                if os.listdir(claim['source_parent']):raise ValueError('unbound installed storage files must be retained')
            else:
                storage_fixture_source(claim)
                if os.listdir(claim['source_parent'])!=['image']:raise ValueError('installed storage retirement has unexpected source entries')
                state['release']=encrypted_control_unreferenced(claim)
                os.unlink(claim['image'])
            os.rmdir(claim['source_parent']);os.rmdir(claim['mountpoint']);state['status']='retired'
        save_record(journal/'state.json',state)
        guard_owner(owner, allow_confirmed_reboot=allow_reboot)
        return {'schema':1,'claim':claim,'state':state}
    finally:os.close(descriptor)


def administrator_storage_fixture_source(*, allow_ufs=False, allow_metadata=False, native_filesystem=None,
                                         luks_format='luks2', configured_close=False, allow_reboot=False):
    if allow_metadata and luks_format not in {'luks2', 'tcrypt'}:
        raise ValueError('unknown closed metadata fixture format')
    source=administrator_storage_source(allow_ufs=allow_ufs,native_filesystem=native_filesystem,
                                        luks_format=luks_format).rsplit('\ntry:\n raw=',1)[0]
    source+='\nSTORAGE_FIXTURE_BASE='+repr(STORAGE_FIXTURE_BASE)+'\n'
    functions = [root_directory, save_record, encrypted_control_unreferenced, storage_fixture_directories,
                 vault_stage, preserve_failed_stage, protect_configured_close_directory,
                 linux_create_cipher, storage_fixture_source, storage_fixture_reboot_filesystems,
                 storage_fixture_reboot, storage_fixture_operation]
    if allow_metadata and luks_format == 'tcrypt':
        functions.append(linux_veracrypt_create_cipher)
    elif allow_metadata:
        functions.extend((decode_luks1_profile, read_luks1_profile))
    source += '\n'.join(inspect.getsource(function) for function in functions)
    source+=f'''
try:
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('installed storage fixture request exceeds its bound')
 print(json.dumps(storage_fixture_operation(load_json(raw),allow_ufs={allow_ufs!r},allow_metadata={allow_metadata!r},native_filesystem={native_filesystem!r},luks_format={luks_format!r},configured_close={configured_close!r},allow_reboot={allow_reboot!r}),sort_keys=True,allow_nan=False))
except BaseException as error:
 print(json.dumps({{'schema':1,'state':'refused','error_type':type(error).__name__,'error':'installed storage fixture refused'}}))
 raise SystemExit(1)
'''
    if len(source.encode())>=128*1024:raise ValueError('installed storage fixture source exceeds its bound')
    return source
