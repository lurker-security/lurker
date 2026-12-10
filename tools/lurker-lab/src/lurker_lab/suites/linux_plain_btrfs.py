"""Create and retire a plain native Linux Btrfs backing for a directory vault."""

import inspect
import os
from pathlib import Path
import pwd
import re
import shutil

from .bundles import load_json
from .encrypted_control import encrypted_control_unreferenced
from .linux_guard import guard_owner, root_directory, root_path, save_record
from .linux_loop_identity import administrator_loop_source, observe_linux_loop, storage_source_record
from .linux_btrfs_identity import decode_btrfs_identity, linux_btrfs_identity
from .linux_state import mount_inventory
from .mount_paths import mount_root_metadata, open_mount_directory
from .mounted_identity import linux_mount_identity, mount_unescape
from .storage_native_command import storage_native_command


PLAIN_BASE = Path('/var/db/lurker-lab/plain-btrfs')
IMAGE_BYTES = 512 * 1024**2


def plain_tool(name):
    path = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin')
    if path is None:
        raise ValueError(f'Plain Btrfs requires the native {name} tool')
    return str(root_path(Path(path).resolve(strict=True)))


def plain_mount_row(mountpoint):
    rows = mount_inventory(Path('/proc/self/mountinfo').read_text())
    selected = [row for row in rows if mount_unescape(row['mountpoint']) == mountpoint]
    if len(selected) > 1:
        raise ValueError('Plain Btrfs backing has stacked native mounts')
    return selected[0] if selected else None


def plain_backing_observation(claim, row):
    source = mount_unescape(row['source'])
    if (row['filesystem'] != 'btrfs' or row['root'] != '/'
            or not {'rw', 'nodev', 'nosuid', 'noexec'} <= set(row['options'])):
        raise ValueError('Plain backing is not the assigned writable Btrfs root')
    descriptor = open_mount_directory(claim['mountpoint'])
    try:
        mount = linux_mount_identity(claim['mountpoint'], descriptor)
        if (mount['source'] != source or mount['filesystem'] != 'btrfs' or mount['readonly'] is not False
                or mount['mount_id'] != str(row['id']) or mount['root']['uid'] != 0):
            raise ValueError('Held Btrfs directory differs from the assigned native mount row')
        loop = observe_linux_loop({'schema': 1, 'lock': claim['lock'], 'image': claim['image'],
                                   'expected_image': claim['source'], 'loop': source}, live_payload=True)
        filesystem = linux_btrfs_identity(descriptor, expected_loop=loop['loop'])
        if loop['readonly'] or not loop['autoclear'] or filesystem['device_bytes'] != loop['bytes']:
            raise ValueError('Plain Btrfs extent or loop release policy changed')
        if linux_mount_identity(claim['mountpoint'], descriptor) != mount:
            raise ValueError('Plain Btrfs mount changed during observation')
    finally:
        os.close(descriptor)
    return {'mount': mount, 'loop': loop, 'filesystem': {name: value for name, value in filesystem.items() if name != 'bytes_used'}}


def plain_login_directory(claim, observed):
    directory = Path(claim['mountpoint']) / 'data'
    info = directory.lstat()
    if (info.st_mode != 0o40700 or info.st_dev != observed['mount']['root']['device']
            or info.st_uid != claim['lock']['uid'] or info.st_gid != claim['gid']):
        raise ValueError('Btrfs data directory changed its caller or filesystem identity')
    return {'path': str(directory), **mount_root_metadata(info)}


def plain_btrfs_operation(request):
    import fcntl

    if (not isinstance(request, dict) or set(request) != {'schema', 'lock', 'transaction', 'action'}
            or type(request['schema']) is not int or request['schema'] != 1
            or not isinstance(request['transaction'], str) or re.fullmatch('[a-f0-9]{32}', request['transaction']) is None
            or request['action'] not in ('prepare', 'observe', 'retire')):
        raise ValueError('Plain Btrfs requires its fixed machine lock and transaction')
    owner = guard_owner(request['lock'])
    action, transaction = request['action'], request['transaction']
    prefix = PLAIN_BASE / transaction
    if action == 'prepare':
        formatter, mount = plain_tool('mkfs.btrfs'), plain_tool('mount')
        capacity = os.statvfs(PLAIN_BASE.parent)
        available = capacity.f_bavail * capacity.f_frsize
        if available < IMAGE_BYTES:
            return {'schema': 1, 'transaction': transaction, 'status': 'blocked', 'path': str(PLAIN_BASE.parent),
                    'required_bytes': IMAGE_BYTES, 'available_bytes': available}
        root_directory(PLAIN_BASE, 0o755)
        prefix.mkdir(mode=0o711)
        prefix.chmod(0o711)
    root_path(prefix, True)
    journal = root_directory(prefix / 'journal')
    descriptor = os.open(journal / 'guard', os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root_path(journal / 'guard')
        claim_path, opened_path, retired_path = (journal / name for name in ('claim.json', 'mounted.json', 'retired.json'))
        mountpoint, image = prefix / 'backing', journal / 'backing.img'
        if action == 'prepare':
            mountpoint.mkdir(mode=0o700)
            gid = pwd.getpwuid(owner['uid']).pw_gid
            source = os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.ftruncate(source, IMAGE_BYTES)
                os.fchown(source, owner['uid'], gid)
                os.fsync(source)
                identity = storage_source_record(os.fstat(source))
            finally:
                os.close(source)
            claim = {'lock': owner, 'transaction': transaction, 'image': str(image), 'source': identity,
                     'mountpoint': str(mountpoint), 'underlay': mount_root_metadata(mountpoint.lstat()), 'gid': gid}
            save_record(claim_path, claim)
            storage_native_command(journal, 'format-btrfs', [formatter, '-q', str(image)])
            storage_native_command(journal, 'mount-btrfs', [mount, '-t', 'btrfs', '-o', 'loop,nodev,nosuid,noexec',
                                                           str(image), str(mountpoint)])
        else:
            claim = load_json(root_path(claim_path).read_bytes())
            if (claim['lock'] != owner or claim['transaction'] != transaction
                    or claim['image'] != str(image) or claim['mountpoint'] != str(mountpoint)):
                raise ValueError('Plain Btrfs directory differs from its original transaction')
            if action == 'retire' and retired_path.exists():
                receipt = load_json(root_path(retired_path).read_bytes())
                if (os.path.lexists(image) or os.path.lexists(mountpoint)
                        or receipt['transaction'] != transaction or receipt['status'] != 'retired'):
                    raise ValueError('Retired Btrfs backing reappeared')
                guard_owner(owner)
                return receipt
        if storage_source_record(image.lstat()) != claim['source']:
            raise ValueError('Plain Btrfs backing file changed its original identity')
        row = plain_mount_row(claim['mountpoint'])
        if action == 'retire':
            if row is not None:
                observation = plain_backing_observation(claim, row)
                if opened_path.exists() and load_json(root_path(opened_path).read_bytes())['backing'] != observation:
                    raise ValueError('Plain Btrfs backing changed before its ordinary unmount')
                storage_native_command(journal, 'unmount-btrfs', [plain_tool('umount'), str(mountpoint)])
            if plain_mount_row(claim['mountpoint']) is not None:
                raise ValueError('Plain Btrfs backing still has its original native mount')
            if mount_root_metadata(mountpoint.lstat()) != claim['underlay'] or any(mountpoint.iterdir()):
                raise ValueError('Plain Btrfs backing changed its original empty underlay')
            release = encrypted_control_unreferenced(claim)
            image.unlink()
            mountpoint.rmdir()
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'retired', 'release': release}
            save_record(retired_path, receipt)
        else:
            if row is None:
                raise ValueError('Plain Btrfs backing has no native mount')
            backing = plain_backing_observation(claim, row)
            if action == 'prepare':
                directory = mountpoint / 'data'
                directory.mkdir(mode=0o700)
                os.chown(directory, owner['uid'], claim['gid'])
            receipt = {'schema': 1, 'transaction': transaction, 'status': 'ready',
                       'backing': backing, 'directory': plain_login_directory(claim, backing)}
            if action == 'prepare':
                save_record(opened_path, receipt)
            elif receipt != load_json(root_path(opened_path).read_bytes()):
                raise ValueError('Plain Btrfs backing differs from its original mounted identity')
        guard_owner(owner)
        return receipt
    finally:
        os.close(descriptor)


def administrator_plain_btrfs_source():
    source = administrator_loop_source().split('\ntry:\n raw=', 1)[0]
    source += '\nimport os,pwd,re,shutil\nfrom pathlib import Path\n_storage_children=[]\n'
    source += f'PLAIN_BASE=Path({str(PLAIN_BASE)!r})\nIMAGE_BYTES={IMAGE_BYTES}\n'
    source += '\n'.join(inspect.getsource(function) for function in (
        root_directory, save_record, mount_root_metadata, mount_inventory, mount_unescape, linux_mount_identity,
        decode_btrfs_identity, linux_btrfs_identity, storage_native_command, encrypted_control_unreferenced,
        plain_tool, plain_mount_row, plain_backing_observation, plain_login_directory, plain_btrfs_operation))
    source += '''
try:
 os.umask(0o077)
 raw=sys.stdin.buffer.read(16385)
 if len(raw)>16384:raise ValueError('Plain Btrfs request exceeds its size bound')
 print(json.dumps(plain_btrfs_operation(load_json(raw)),sort_keys=True,allow_nan=False),flush=True)
except Exception as error:
 print(json.dumps({'schema':1,'status':'refused','problem':str(error)}),flush=True)
 raise SystemExit(1)
'''
    if len(source.encode()) >= 128 * 1024:
        raise ValueError('Plain Btrfs administrator program exceeds its byte limit')
    return source
