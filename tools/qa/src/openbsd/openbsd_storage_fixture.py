"""Own an OpenBSD CRYPTO file fixture and observe its native lifecycle."""

from contextlib import contextmanager
import fcntl
import inspect
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile

from lurker_lab.common.records import json_bytes, reject_constant, unique_object
from lurker_lab.suites.bsd.bsd_mounts import parse_native_mounts
from lurker_lab.common.transport.bsd_reboot_handoff import confirmed_bsd_handoff
from lurker_lab.suites.bsd.bsd_vnodes import bsd_active_references
from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.linux.linux_exfat_identity import decode_exfat_boot_sector
from lurker_lab.suites.linux.linux_guard import save_record
from lurker_lab.suites.linux.linux_loop_identity import storage_source_record
from lurker_lab.suites.linux.linux_ntfs_identity import decode_ntfs_boot_sector
from lurker_lab.common.mount_paths import mount_root_metadata, open_mount_directory
from lurker_lab.common.checks.native_probe import NativeProbeTimeout, native_query
from .openbsd_crypto_chain import (crypto_volume, native_mount_record, observe_openbsd_crypto_chain,
                                    openbsd_crypto_exchange_disk, writable_mount_flags)
from .openbsd_crypto_devices import (FFS1_OFFSET, FFS2_OFFSET, SUPERBLOCK_SIZE, ffs1_identity, ffs2_identity, node_identity, raw_ffs1_identity, raw_ffs2_identity,
                                     raw_node, vnode_backing_identity)
from .openbsd_crypto_release import openbsd_crypto_released
from .openbsd_exchange_filesystem import (OPENBSD_EXCHANGE_TOOLS, openbsd_exchange_extent, openbsd_exchange_filesystem,
                                          openbsd_exchange_writer)
from lurker_lab.common.openbsd_guard import boot_identity, guard_owner, root_directory, root_path
from .openbsd_mount import observe_openbsd_mount
from .openbsd_storage import parse_disks, vnode_nodes


OPENBSD_FIXTURE_BASE = '/srv/build/lurker/protected/lab/openbsd-storage-fixtures'
OPENBSD_FIXTURE_SCOPE = 'installed-openbsd-storage-fixture'
OPENBSD_FIXTURE_PHASES = ('write', 'append', 'verify')


def openbsd_fixture_directories(claim, *, mounted):
    for key in (('source_parent',) if mounted else ('source_parent', 'mountpoint')):
        path = Path(claim[key])
        if key == 'source_parent' and claim['configured_close']:
            root_path(path, True)
        descriptor = open_mount_directory(str(path))
        try:
            info = os.fstat(descriptor)
            if (mount_root_metadata(info) != claim[key + '_identity'] or info.st_dev != path.parent.stat().st_dev):
                raise ValueError('OpenBSD fixture directory differs from its original identity')
            if key == 'mountpoint' and os.listdir(descriptor):
                raise ValueError('OpenBSD closed fixture mountpoint is not empty')
        finally:
            os.close(descriptor)


def openbsd_fixture_image(claim):
    parent = open_mount_directory(claim['source_parent'])
    try:
        if os.listdir(parent) != ['image']:
            raise ValueError('OpenBSD fixture must contain one private container')
        descriptor = os.open('image', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            record = storage_source_record(os.fstat(descriptor))
            if ((record['uid'], record['gid'], record['mode'], record['links'], record['bytes']) !=
                    (claim['lock']['uid'], claim['gid'], stat.S_IFREG | 0o600, 1, 536870912)
                    or record != storage_source_record(os.stat('image', dir_fd=parent, follow_symlinks=False))
                    or (claim['source'] is not None and record != claim['source'])):
                raise ValueError('OpenBSD original private container identity changed')
            return record
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def openbsd_fixture_queries(directory):
    sequence = 0

    def query(argv):
        nonlocal sequence
        sequence += 1
        result = native_query(directory, f'read-{sequence}', argv, timeout=45, limit=16 * 1024**2)
        return {'exit': result['exit'], 'stdout': Path(result['stdout']['path']).read_text(),
                'stderr': Path(result['stderr']['path']).read_text()}

    return query


def openbsd_fixture_operation(request, *, configured_close=False, filesystem='ufs2', allow_reboot=False):
    fields = {'schema', 'lock', 'transaction', 'action'}
    opens = {'observe-open-' + phase for phase in OPENBSD_FIXTURE_PHASES}
    closes = {'observe-close-' + phase for phase in OPENBSD_FIXTURE_PHASES}
    actions = {'prepare', 'inspect', 'bind-source', 'verify-closed', 'retire', 'observe-payload'} | opens | closes
    if allow_reboot:
        if configured_close or filesystem != 'ufs2':
            raise ValueError('OpenBSD CRYPTO reboot requires the default FFSv2 fixture')
        actions.update({'reboot-ready', 'observe-reboot'})
    if (filesystem not in ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS) or filesystem != 'ufs2' and configured_close
            or not isinstance(request, dict) or type(request.get('schema')) is not int or request['schema'] != 1
            or not isinstance(request.get('action'), str) or request['action'] not in actions
            or not isinstance(request.get('transaction'), str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None):
        raise ValueError('OpenBSD fixture request is outside its fixed contract')
    action = request['action']
    if action in opens | {'observe-payload'}:
        fields.add('expected_mount')
    if set(request) != fields:
        raise ValueError('OpenBSD fixture request has unexpected fields')
    guard_options = {'allow_confirmed_reboot': True} if allow_reboot else {}
    owner = guard_owner(request['lock'], **guard_options)
    boot = boot_identity() if allow_reboot else None
    chain_options = {'boot': boot} if allow_reboot else {}
    transaction = request['transaction']
    prefix = Path(OPENBSD_FIXTURE_BASE) / transaction
    source, mountpoint = prefix / 'source', prefix / 'mnt'
    if action == 'prepare':
        root_directory(prefix.parent, 0o755)
        prefix.mkdir(mode=0o755)
        prefix.chmod(0o755)
        journal = root_directory(prefix / 'journal')
        login = pwd.getpwuid(owner['uid'])
        for leaf in (source, mountpoint):
            if leaf == source and configured_close:
                root_directory(leaf, 0o755)
                continue
            leaf.mkdir(mode=0o700)
            os.chown(leaf, login.pw_uid, login.pw_gid)
            leaf.chmod(0o700)
        claim = {'schema': 1, 'scope': OPENBSD_FIXTURE_SCOPE, 'lock': owner, 'transaction': transaction,
                 'gid': login.pw_gid, 'image': str(source / 'image'), 'source_parent': str(source),
                 'mountpoint': str(mountpoint), 'source': None, 'profile': None, 'configured_close': configured_close,
                 'source_parent_identity': mount_root_metadata(source.lstat()),
                 'mountpoint_identity': mount_root_metadata(mountpoint.lstat())}
        if filesystem != 'ufs2':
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
        if (claim['scope'] != OPENBSD_FIXTURE_SCOPE or claim['lock'] != owner or claim['transaction'] != transaction
                or claim['configured_close'] is not configured_close or claim['image'] != str(source / 'image')
                or claim.get('filesystem', 'ufs2') != filesystem
                or claim.get('reboot', False) is not allow_reboot
                or claim['source_parent'] != str(source) or claim['mountpoint'] != str(mountpoint)
                or state['status'] not in {'prepared', 'closed', 'open', 'retired'}
                or type(state['sequence']) is not int or not 0 <= state['sequence'] < 1000000
                or type(state['next_phase']) is not int or not 0 <= state['next_phase'] <= len(OPENBSD_FIXTURE_PHASES)):
            raise ValueError('OpenBSD fixture has an unexpected original owner, path, or state')
        if action == 'inspect':
            return {'schema': 1, 'claim': claim, 'state': state}
        if allow_reboot and action != 'observe-reboot':
            if state['boot'] != boot or ('reboot_from' in state and 'reboot_after' not in state):
                raise ValueError('OpenBSD CRYPTO fixture is waiting for its original reboot')
        if state['pending_action'] is not None:
            raise ValueError('OpenBSD fixture cannot repeat an uncertain operation')
        if action == 'observe-payload':
            if state['status'] != 'open' or state['current_chain']['mount'] != request['expected_mount']:
                raise ValueError('OpenBSD payload observation requires its original open fixture')
            openbsd_fixture_directories(claim, mounted=True)
            openbsd_fixture_image(claim)
            directory = Path(tempfile.mkdtemp(prefix='payload-observe-', dir=journal))
            chain = observe_openbsd_crypto_chain(claim, request['expected_mount'], openbsd_fixture_queries(directory),
                                                 **chain_options)
            if chain != state['current_chain']:
                raise ValueError('OpenBSD original source chain changed during the payload')
            return chain
        index = state['next_phase']
        phase = OPENBSD_FIXTURE_PHASES[index] if index < len(OPENBSD_FIXTURE_PHASES) else None
        allowed = {'prepared': {'prepare', 'bind-source', 'retire'}, 'closed': {'verify-closed', 'retire'},
                   'open': set(), 'retired': set()}[state['status']]
        if state['status'] == 'closed' and phase:
            allowed.add('observe-open-' + phase)
        if state['status'] == 'open' and phase:
            allowed.add('observe-close-' + phase)
            if allow_reboot and phase == 'append':
                allowed.update({'reboot-ready', 'observe-reboot'})
        if action not in allowed or (action == 'prepare' and state['sequence'] != 0):
            raise ValueError('OpenBSD fixture action changed the original phase order')
        state.update(sequence=state['sequence'] + 1, pending_action=action)
        save_record(journal / 'state.json', state)
        directory = root_directory(journal / f'action-{state["sequence"]}')
        query = openbsd_fixture_queries(directory)
        openbsd_fixture_directories(claim, mounted=action in opens or action == 'reboot-ready')
        if action == 'prepare':
            if os.listdir(source):
                raise ValueError('OpenBSD new fixture source directory is not empty')
        elif action == 'bind-source':
            claim['source'] = openbsd_fixture_image(claim)
            state.update(status='closed', release=openbsd_crypto_released(claim, None, query))
            save_record(journal / 'claim.json', claim)
        elif action in opens:
            openbsd_fixture_image(claim)
            chain = observe_openbsd_crypto_chain(claim, request['expected_mount'], query, **chain_options)
            original = chain[filesystem if filesystem in OPENBSD_EXCHANGE_TOOLS else 'ffs']
            if state['original_filesystem'] is not None and state['original_filesystem'] != original:
                raise ValueError('OpenBSD reopen mounted a different original filesystem')
            state.update(status='open', original_filesystem=original, current_chain=chain)
        elif action == 'reboot-ready':
            openbsd_fixture_image(claim)
            if state['current_chain']['boot'] != boot or 'reboot_from' in state:
                raise ValueError('OpenBSD reboot requires the original open append fixture')
            state['reboot_from'] = boot
        elif action == 'observe-reboot':
            marker = root_path('/srv/build/lurker/protected/lab/active/reboot-handoff/from', single=True)
            previous = marker.read_text().strip()
            if (state.get('reboot_from') != previous or state['current_chain']['boot'] != previous
                    or state['boot'] != previous or previous == boot or 'reboot_after' in state):
                raise ValueError('OpenBSD confirmed reboot does not match the original open fixture')
            openbsd_fixture_image(claim)
            release = openbsd_crypto_released(claim, state['current_chain'], query)
            state.update(status='closed', current_chain=None, next_phase=index + 1, release=release,
                         boot=boot, reboot_after=boot)
        elif action in closes:
            openbsd_fixture_image(claim)
            release = openbsd_crypto_released(claim, state['current_chain'], query)
            state.update(status='closed', current_chain=None, next_phase=index + 1, release=release)
        elif action in {'verify-closed', 'retire'}:
            if claim['source'] is not None:
                openbsd_fixture_image(claim)
            elif os.listdir(source):
                raise ValueError('Retain unbound OpenBSD fixture data')
            state['release'] = openbsd_crypto_released(claim, None, query)
            if action == 'retire':
                if claim['source'] is not None:
                    openbsd_fixture_image(claim)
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


def fixture_library(*, configured_close=False, filesystem='ufs2', allow_reboot=False):
    if filesystem not in ('ufs1', 'ufs2', *OPENBSD_EXCHANGE_TOOLS) or filesystem != 'ufs2' and configured_close:
        raise ValueError('OpenBSD fixture requires its assigned native filesystem')
    source = ('import fcntl,hashlib,json,os,platform,pwd,re,stat,struct,sys,tempfile,time\n'
              'from contextlib import contextmanager\nfrom pathlib import Path\n_probe_children=[]\n')
    constants = {'OPENBSD_FIXTURE_BASE': OPENBSD_FIXTURE_BASE, 'OPENBSD_FIXTURE_SCOPE': OPENBSD_FIXTURE_SCOPE,
                 'OPENBSD_FIXTURE_PHASES': OPENBSD_FIXTURE_PHASES, 'CONFIGURED_CLOSE': configured_close,
                 'OPENBSD_FILESYSTEM': filesystem, 'ALLOW_REBOOT': allow_reboot, 'FFS1_OFFSET': FFS1_OFFSET,
                 'FFS2_OFFSET': FFS2_OFFSET,
                 'SUPERBLOCK_SIZE': SUPERBLOCK_SIZE, 'OPENBSD_EXCHANGE_TOOLS': OPENBSD_EXCHANGE_TOOLS}
    source += ''.join(f'{name}={value!r}\n' for name, value in constants.items())
    source += 'VND_QUERY=struct.Struct("@1024siIQ")\nVNDIOCGET=0xc0000000 | (VND_QUERY.size << 16) | (ord("F") << 8) | 3\n'
    functions = (unique_object, reject_constant, json_bytes, load_json, root_path, root_directory, boot_identity,
                 confirmed_bsd_handoff, guard_owner,
                 save_record, NativeProbeTimeout, native_query, bsd_active_references, parse_native_mounts, parse_disks, vnode_nodes,
                 storage_source_record, open_mount_directory, mount_root_metadata, node_identity, raw_node, vnode_backing_identity,
                 ffs1_identity, ffs2_identity, raw_ffs1_identity, raw_ffs2_identity, observe_openbsd_mount,
                 decode_ntfs_boot_sector, decode_exfat_boot_sector, openbsd_exchange_extent, openbsd_exchange_writer,
                 openbsd_exchange_filesystem, crypto_volume, openbsd_crypto_exchange_disk, writable_mount_flags,
                 native_mount_record, observe_openbsd_crypto_chain,
                 openbsd_crypto_released, openbsd_fixture_directories, openbsd_fixture_image, openbsd_fixture_queries)
    return source + '\n'.join(inspect.getsource(function) for function in functions)


def administrator_openbsd_fixture_source(*, configured_close=False, filesystem='ufs2', allow_reboot=False):
    source = fixture_library(configured_close=configured_close, filesystem=filesystem, allow_reboot=allow_reboot)
    source += '\n' + inspect.getsource(openbsd_fixture_operation)
    source += '''
try:
 raw=sys.stdin.buffer.read(32769)
 if len(raw)>32768:raise ValueError('OpenBSD fixture request exceeds its bound')
 print(json.dumps(openbsd_fixture_operation(load_json(raw),configured_close=CONFIGURED_CLOSE,
                                           filesystem=OPENBSD_FILESYSTEM,allow_reboot=ALLOW_REBOOT),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'state':'refused','error_type':type(error).__name__}),flush=True)
 raise SystemExit(1)
finally:
 while any(child.poll() is None for child in _probe_children):time.sleep(0.05)
'''
    if len(source.encode()) >= 64 * 1024:
        raise ValueError('OpenBSD fixture authority source exceeds its bound')
    return source
