"""Observe the lifecycle of one DragonFly CLI-owned LUKS1 file fixture."""

import fcntl
import inspect
import os
from pathlib import Path
import platform
import pwd
import re
import tempfile

from lurker_lab.common.records import reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.bsd.bsd_reader_admin import bounded_regular_file
from lurker_lab.suites.bundles import load_json
from .dragonfly_luks1_chain import (dragonfly_encrypted_fuse_identity, dragonfly_hammer2_luks1_identity, dragonfly_live_mount,
                                   dragonfly_luks1_mount_source, dragonfly_luks1_session, dragonfly_mapper_node,
                                   dragonfly_owned_sessions, dragonfly_storage_read, observe_dragonfly_luks1)
from .dragonfly_mapper_identity import dragonfly_luks1_mappers, dragonfly_mapper_dependencies, parse_dragonfly_mapper_dependencies
from .dragonfly_mount import (DRAGONFLY_ENCRYPTED_FUSE, DRAGONFLY_FIXTURE_BASE, DRAGONFLY_FUSE_LABEL_PREFIX,
                              DRAGONFLY_LUKS1_MOUNTS)
from .dragonfly_plain_fuse import dragonfly_fuse_volume_identity, verify_dragonfly_plain_fuse_label
from .dragonfly_state import parse_disks
from .dragonfly_storage_release import dragonfly_mapper_names, dragonfly_storage_released
from .dragonfly_ufs1_identity import dragonfly_ufs1_identity
from .dragonfly_vnode_identity import decode_dragonfly_vnode, dragonfly_vnode_identity, read_dragonfly_vnode
from lurker_lab.suites.freebsd.freebsd_state import parse_mounts
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_ext4_identity import decode_ext4_superblock
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.suites.linux.linux_luks1_profile import decode_luks1_profile, read_luks1_profile
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.suites.storage.mounted_identity import mount_unescape
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from lurker_lab.suites.packages.pkg_guard import boot_fields, boot_matches, confirmed_pkg_handoff, pkg_boot_identity, guard_owner, root_directory, root_path


DRAGONFLY_FIXTURE_SCOPE = 'installed-dragonfly-storage-fixture'
DRAGONFLY_PHASES = ('write', 'append', 'verify')
DRAGONFLY_LUKS1_CIPHERS = ('aes', 'serpent', 'twofish')


def dragonfly_fixture_directories(claim, mounted):
    for key in ('source_parent',) if mounted else ('source_parent', 'mountpoint'):
        path = Path(claim[key])
        if key == 'source_parent' and claim['configured_close']:
            root_path(path, True)
        descriptor = open_mount_directory(str(path))
        try:
            info = os.fstat(descriptor)
            if mount_root_metadata(info) != claim[key + '_identity'] or info.st_dev != path.parent.stat().st_dev:
                raise ValueError('DragonFly fixture directory differs from its original identity')
            if key == 'mountpoint' and os.listdir(descriptor):
                raise ValueError('DragonFly closed fixture mountpoint is not empty')
        finally:
            os.close(descriptor)


def dragonfly_fixture_source(claim):
    parent = open_mount_directory(claim['source_parent'])
    try:
        if os.listdir(parent) != ['image']:
            raise ValueError('DragonFly fixture requires its single private LUKS1 container')
        descriptor = os.open('image', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            image = storage_source_record(os.fstat(descriptor))
            if (image['uid'], image['gid'], image['mode'], image['links'], image['bytes']) != (
                    claim['lock']['uid'], claim['gid'], 0o100600, 1, 536870912):
                raise ValueError('DragonFly fixture differs from the original private login-owned image')
            profile = read_luks1_profile(descriptor, cipher=claim.get('profile_cipher', 'aes'), system='DragonFly')
            if (image != storage_source_record(os.stat('image', dir_fd=parent, follow_symlinks=False))
                    or claim['source'] is not None and (image != claim['source'] or profile != claim['profile'])):
                raise ValueError('DragonFly fixture image or LUKS1 profile changed')
            return image, profile
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def dragonfly_fixture_queries(directory):
    sequence = 0

    def query(argv):
        nonlocal sequence
        sequence += 1
        result = native_query(directory, f'read-{sequence}', argv, timeout=45, limit=16 * 1024**2)
        return {'exit': result['exit'], 'stdout': Path(result['stdout']['path']).read_text(),
                'stderr': Path(result['stderr']['path']).read_text()}

    return query


def dragonfly_fixture_operation(request, configured_close, profile_cipher='aes', *, filesystem='ufs1', allow_reboot=False):
    fields = {'schema', 'lock', 'transaction', 'action'}
    opens = {'observe-open-' + phase for phase in DRAGONFLY_PHASES}
    closes = {'observe-close-' + phase for phase in DRAGONFLY_PHASES}
    actions = {'prepare', 'inspect', 'bind-source', 'verify-closed', 'retire', 'observe-payload'} | opens | closes
    if allow_reboot:
        if configured_close or profile_cipher != 'aes' or filesystem != 'ufs1':
            raise ValueError('DragonFly reboot requires the default AES LUKS1 and UFS1 fixture')
        actions.update({'reboot-ready', 'observe-reboot'})
    if (platform.system() != 'DragonFly' or platform.machine() != 'x86_64'
            or profile_cipher not in DRAGONFLY_LUKS1_CIPHERS or (configured_close and profile_cipher != 'aes')
            or filesystem not in DRAGONFLY_LUKS1_MOUNTS or (filesystem != 'ufs1' and (configured_close or profile_cipher != 'aes'))
            or not isinstance(request, dict) or type(request.get('schema')) is not int or request['schema'] != 1
            or not isinstance(request.get('action'), str) or request['action'] not in actions
            or not isinstance(request.get('transaction'), str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('DragonFly fixture request is outside its fixed native contract')
    action, transaction = request['action'], request['transaction']
    if action in opens | {'observe-payload'}:
        fields.add('expected_mount')
    if set(request) != fields:
        raise ValueError('DragonFly fixture request has unexpected fields')
    guard_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **guard_options)
    boot = pkg_boot_identity() if allow_reboot else None
    chain_options = {'boot': boot} if allow_reboot else {}
    prefix = Path(DRAGONFLY_FIXTURE_BASE) / transaction
    source, mountpoint = prefix / 'source', prefix / 'mnt'
    if len(os.fsencode(mountpoint)) >= 80:
        raise ValueError('DragonFly fixture mountpoint exceeds the native identity limit')
    if action == 'prepare':
        root_directory(prefix.parent, 0o755)
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
        journal = root_directory(prefix / 'journal')
        login = pwd.getpwuid(owner['uid'])
        for leaf in (source, mountpoint):
            if leaf == source and configured_close:
                root_directory(source, 0o755)
                continue
            leaf.mkdir(mode=0o700)
            os.chown(leaf, login.pw_uid, login.pw_gid)
            leaf.chmod(0o700)
        claim = {'schema': 1, 'scope': DRAGONFLY_FIXTURE_SCOPE, 'lock': owner, 'transaction': transaction,
                 'image': str(source / 'image'), 'source_parent': str(source), 'mountpoint': str(mountpoint),
                 'source_parent_identity': mount_root_metadata(source.lstat()), 'mountpoint_identity': mount_root_metadata(mountpoint.lstat()),
                 'gid': login.pw_gid, 'configured_close': configured_close, 'luks_format': 'luks1', 'source': None, 'profile': None}
        if profile_cipher != 'aes':
            claim['profile_cipher'] = profile_cipher
        if filesystem != 'ufs1':
            claim['filesystem'] = filesystem
        state = {'schema': 1, 'status': 'prepared', 'next_phase': 0, 'sequence': 0, 'pending_action': None,
                 'original_filesystem': None, 'current_chain': None}
        if allow_reboot:
            claim['reboot'] = True
            state['boot'] = boot
        save_record(journal / 'claim.json', claim)
        save_record(journal / 'state.json', state)
    else:
        journal = root_path(prefix / 'journal', True)
    descriptor = os.open(journal / 'guard', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        root_path(journal / 'guard', single=True)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = load_json(root_path(journal / 'claim.json', single=True).read_bytes())
        state = load_json(root_path(journal / 'state.json', single=True).read_bytes())
        if (claim['lock'] != owner or claim['scope'] != DRAGONFLY_FIXTURE_SCOPE or claim['transaction'] != transaction
                or claim['configured_close'] is not configured_close or claim['luks_format'] != 'luks1'
                or claim.get('profile_cipher', 'aes') != profile_cipher
                or claim.get('filesystem', 'ufs1') != filesystem
                or claim.get('reboot', False) is not allow_reboot
                or claim['image'] != str(source / 'image') or claim['source_parent'] != str(source)
                or claim['mountpoint'] != str(mountpoint) or state['status'] not in {'prepared', 'closed', 'open', 'retired'}
                or type(state['sequence']) is not int or not 0 <= state['sequence'] < 1000000
                or type(state['next_phase']) is not int or not 0 <= state['next_phase'] <= len(DRAGONFLY_PHASES)):
            raise ValueError('DragonFly fixture differs from its original assigned state')
        if action == 'inspect':
            return {'schema': 1, 'claim': claim, 'state': state}
        if allow_reboot and action != 'observe-reboot':
            if state['boot'] != boot or ('reboot_from' in state and 'reboot_after' not in state):
                raise ValueError('DragonFly LUKS1 fixture is waiting for its original reboot')
        if state['pending_action'] is not None:
            raise ValueError('DragonFly fixture cannot repeat an uncertain operation')
        if action == 'observe-payload':
            if state['status'] != 'open' or state['current_chain']['mount'] != request['expected_mount']:
                raise ValueError('DragonFly payload requires its original held mount')
            directory = Path(tempfile.mkdtemp(prefix='payload-observe-', dir=journal))
            dragonfly_fixture_directories(claim, mounted=True)
            dragonfly_fixture_source(claim)
            chain = observe_dragonfly_luks1(claim, request['expected_mount'], dragonfly_fixture_queries(directory),
                                            **chain_options)
            if chain != state['current_chain']:
                raise ValueError('DragonFly source changed during the mounted payload')
            guard_owner(owner, **guard_options)
            return chain
        index = state['next_phase']
        phase = DRAGONFLY_PHASES[index] if index < len(DRAGONFLY_PHASES) else None
        allowed = {'prepared': {'prepare', 'bind-source', 'retire'}, 'closed': {'verify-closed', 'retire'},
                   'open': set(), 'retired': set()}[state['status']]
        if state['status'] == 'closed' and phase:
            allowed.add('observe-open-' + phase)
        if state['status'] == 'open' and phase:
            allowed.add('observe-close-' + phase)
            if allow_reboot and phase == 'append':
                allowed.update({'reboot-ready', 'observe-reboot'})
        if action not in allowed or action == 'prepare' and state['sequence'] != 0:
            raise ValueError('DragonFly fixture action changed the original phase order')
        state.update(sequence=state['sequence'] + 1, pending_action=action)
        save_record(journal / 'state.json', state)
        query = dragonfly_fixture_queries(root_directory(journal / f'action-{state["sequence"]}'))
        dragonfly_fixture_directories(claim, mounted=action in opens or action == 'reboot-ready')
        if action == 'prepare':
            if os.listdir(source):
                raise ValueError('DragonFly new fixture source directory is not empty')
        elif action == 'bind-source':
            claim['source'], claim['profile'] = dragonfly_fixture_source(claim)
            state.update(status='closed', release=dragonfly_storage_released(claim, None, query))
            save_record(journal / 'claim.json', claim)
        elif action in opens:
            dragonfly_fixture_source(claim)
            chain = observe_dragonfly_luks1(claim, request['expected_mount'], query, **chain_options)
            volume = chain['filesystem']
            if state['original_filesystem'] is not None and state['original_filesystem'] != volume:
                raise ValueError(f'DragonFly reopened a different {filesystem.upper()} filesystem')
            state.update(status='open', original_filesystem=volume, current_chain=chain)
        elif action == 'reboot-ready':
            dragonfly_fixture_source(claim)
            if state['current_chain']['boot'] != boot or 'reboot_from' in state:
                raise ValueError('DragonFly reboot requires the original open append fixture')
            state['reboot_from'] = boot
        elif action == 'observe-reboot':
            marker = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from', single=True)
            previous = marker.read_text().strip()
            if (state.get('reboot_from') != previous or state['current_chain']['boot'] != previous
                    or state['boot'] != previous or previous == boot or 'reboot_after' in state):
                raise ValueError('DragonFly confirmed reboot does not match the original open fixture')
            dragonfly_fixture_source(claim)
            release = dragonfly_storage_released(claim, state['current_chain'], query)
            state.update(status='closed', current_chain=None, next_phase=index + 1, release=release,
                         boot=boot, reboot_after=boot)
        elif action in closes:
            dragonfly_fixture_source(claim)
            release = dragonfly_storage_released(claim, state['current_chain'], query)
            state.update(status='closed', current_chain=None, next_phase=index + 1, release=release)
        elif action in {'verify-closed', 'retire'}:
            if claim['source'] is not None:
                dragonfly_fixture_source(claim)
            elif os.listdir(source):
                raise ValueError('DragonFly fixture cannot remove an unbound file')
            state['release'] = dragonfly_storage_released(claim, None, query)
            if action == 'retire':
                if claim['source'] is not None:
                    dragonfly_fixture_source(claim)
                    os.unlink(claim['image'])
                os.rmdir(source)
                os.rmdir(mountpoint)
                state['status'] = 'retired'
        guard_owner(owner, **guard_options)
        state['pending_action'] = None
        save_record(journal / 'state.json', state)
        return {'schema': 1, 'claim': claim, 'state': state}
    finally:
        os.close(descriptor)


def fixture_library(*, configured_close=False, profile_cipher='aes', filesystem='ufs1',
                                            allow_reboot=False):
    source = ('import fcntl,json,os,platform,pwd,re,stat,struct,sys,tempfile,time\n'
              'from pathlib import Path\n_probe_children=[]\n')
    constants = {'DRAGONFLY_FIXTURE_BASE': DRAGONFLY_FIXTURE_BASE, 'DRAGONFLY_FIXTURE_SCOPE': DRAGONFLY_FIXTURE_SCOPE,
                 'DRAGONFLY_PHASES': DRAGONFLY_PHASES, 'CONFIGURED_CLOSE': configured_close, 'ALLOW_REBOOT': allow_reboot,
                 'DRAGONFLY_LUKS1_CIPHERS': DRAGONFLY_LUKS1_CIPHERS, 'PROFILE_CIPHER': profile_cipher,
                 'DRAGONFLY_LUKS1_MOUNTS': DRAGONFLY_LUKS1_MOUNTS, 'DRAGONFLY_ENCRYPTED_FUSE': DRAGONFLY_ENCRYPTED_FUSE,
                 'DRAGONFLY_FUSE_LABEL_PREFIX': DRAGONFLY_FUSE_LABEL_PREFIX, 'FILESYSTEM': filesystem}
    source += ''.join(f'{name}={value!r}\n' for name, value in constants.items())
    functions = (unique_object, reject_constant, load_json, bounded_regular_file, root_path, root_directory,
                 boot_fields, boot_matches, confirmed_pkg_handoff, pkg_boot_identity, guard_owner,
                 save_record, NativeProbeTimeout, native_query,
                 parse_mounts, mount_unescape, mount_root_metadata, open_mount_directory, storage_source_record,
                 decode_luks1_profile, read_luks1_profile, read_dragonfly_vnode, decode_dragonfly_vnode,
                 dragonfly_vnode_identity, parse_dragonfly_mapper_dependencies, dragonfly_mapper_dependencies,
                 dragonfly_luks1_mappers, dragonfly_ufs1_identity, dragonfly_hammer2_luks1_identity,
                 decode_exfat_boot_sector, decode_ext4_superblock, decode_ntfs_boot_sector, dragonfly_fuse_volume_identity,
                 verify_dragonfly_plain_fuse_label, dragonfly_encrypted_fuse_identity, dragonfly_luks1_mount_source,
                 dragonfly_owned_sessions, dragonfly_luks1_session, dragonfly_storage_read, dragonfly_live_mount,
                 dragonfly_mapper_node, observe_dragonfly_luks1, parse_disks, active_references, dragonfly_mapper_names,
                 dragonfly_storage_released, dragonfly_fixture_directories, dragonfly_fixture_source,
                 dragonfly_fixture_queries)
    return source + '\n'.join(inspect.getsource(function) for function in functions)


def administrator_dragonfly_fixture_source(*, configured_close=False, profile_cipher='aes', filesystem='ufs1',
                                            allow_reboot=False):
    source = fixture_library(configured_close=configured_close, profile_cipher=profile_cipher,
                             filesystem=filesystem, allow_reboot=allow_reboot)
    source += '\n' + inspect.getsource(dragonfly_fixture_operation)
    source += '''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('DragonFly fixture request exceeds its bound')
 print(json.dumps(dragonfly_fixture_operation(load_json(raw),CONFIGURED_CLOSE,PROFILE_CIPHER,
                                             filesystem=FILESYSTEM,allow_reboot=ALLOW_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    # Leave room for the environment within DragonFly's 256 KiB argument limit.
    if len(source.encode()) >= 80 * 1024:
        raise ValueError('DragonFly fixture authority source exceeds its bound')
    return source
